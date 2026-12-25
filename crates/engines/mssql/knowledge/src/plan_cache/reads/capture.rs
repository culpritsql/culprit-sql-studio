//! Read one cache layout, carry its statement witnesses and qualify the same physical owner at EOF.
use crate::{
    local_source::Context,
    plan_cache::runtime::CachedStatementContext,
    plan_capture::{
        PlanInputOrigin,
        cache::{CacheFocus, CacheHeader, CacheRead, CacheRow},
    },
    row::{NativeRow, RowError, decode_rows, invalid_data},
    session::{Opening, ReadError, SqlServerSession, StreamHolder, StreamQuery, StreamRequest},
    sql_parameter::{SqlParameter, limit_parameter},
};
use culprit_model::{Result, coverage::UnreadCount};
use culprit_protocol::{CollectionBudget, CollectionStop, SnapshotRecheck, SnapshotScope, SourcePartition};
use std::convert::Infallible;
pub mod cached_definitions;
pub mod cached_runtime;
pub mod grants;
pub mod retained_definitions;
/// Cache plans carry a row-level database and role witness. Grant statistics are observed on an Azure primary,
/// including partially identified sessions whose evidence cannot establish complete scope.
#[derive(Clone, Copy)]
pub enum CacheAuthority {
    StatementFrame,
    AzurePrimary,
}
impl CacheAuthority {
    fn admit(self, owner: &Context) -> Result<()> {
        match self {
            Self::StatementFrame => {
                owner.require_server()?;
                if !owner.is_qualified() || !owner.source_partition()?.is_qualified() {
                    return Err(CollectionStop::SourceUnavailable.error());
                }
                Ok(())
            }
            Self::AzurePrimary => owner.require_azure_primary(),
        }
    }
    fn check_rows(self, rows: &[NativeRow], owner: &Context) -> Result<()> {
        if matches!(self, Self::StatementFrame) {
            for row in rows {
                crate::plan_cache::reads::cached_statements::acquisition_frame::require_role(
                    row,
                    owner.activity.writable,
                )?;
                let database_id = crate::row::narrow::<u32>(crate::row::integer(row, "database_id")?)?;
                if database_id != owner.database_id {
                    return Err(CollectionStop::SourceChanged.error());
                }
            }
        }
        Ok(())
    }
    fn confirms(self, before: &Context, after: &Context) -> bool {
        match self {
            Self::StatementFrame => before.same_source(after),
            Self::AzurePrimary => before.same_observed_source(after),
        }
    }
}

#[async_trait::async_trait]
pub trait CacheRecipe: Send + Sync {
    type Layout: Send + Sync;
    const READ: CacheRead;
    const AUTHORITY: CacheAuthority = CacheAuthority::StatementFrame;
    fn require_platform(&self, _: &Context) -> Result<()> {
        Ok(())
    }
    async fn layout<R: SqlServerSession>(
        &self,
        reader: &mut R,
        budget: &CollectionBudget,
        selected: Option<&CachedStatementContext>,
    ) -> Result<Option<Self::Layout>>;
    fn query(&self, layout: &Self::Layout) -> String;
    fn parameters(&self, _: &Self::Layout, limit: usize) -> Result<Vec<SqlParameter>> {
        limit_parameter(limit)
    }
    fn decode(&self, row: &NativeRow, layout: &Self::Layout, origin: PlanInputOrigin<'_>)
    -> Result<CacheRow, RowError>;
    fn observe_batch(&self, _: &[NativeRow], _: &mut Self::Layout) -> Result<()> {
        Ok(())
    }
    async fn recheck<R: SqlServerSession>(&self, _: &mut R, _: &Self::Layout) -> Result<()> {
        Ok(())
    }
}
async fn admit(reader: &mut impl SqlServerSession, owner: &Context) -> Result<()> {
    if owner.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
        crate::resources::reads::admission::admit_resources(reader).await
    } else {
        crate::resources::reads::instance_admission::admit_instance_resources(reader).await
    }
    .map_err(ReadError::into_error)
}
struct ObservedCache<L> {
    owner: Context,
    layout: Option<L>,
    unread_counts: Vec<UnreadCount>,
}
pub struct CacheCapture<D: CacheRecipe> {
    recipe: D,
    budget: CollectionBudget,
    focus: Option<CacheFocus>,
    host: String,
    port: u16,
    observed: Option<ObservedCache<D::Layout>>,
}
impl<D: CacheRecipe> CacheCapture<D> {
    pub fn new(recipe: D, budget: CollectionBudget, focus: Option<CacheFocus>, host: String, port: u16) -> Self {
        Self { recipe, budget, focus, host, port, observed: None }
    }
    fn original(&self) -> Result<&ObservedCache<D::Layout>> {
        self.observed.as_ref().ok_or_else(invalid_data)
    }
}
#[async_trait::async_trait]
impl<D: CacheRecipe> crate::session::StreamDeclaration for CacheCapture<D> {
    type Header = CacheHeader;
    type Row = CacheRow;
    async fn describe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<CacheHeader> {
        self.observed = None;
        if self.focus.is_some() && D::READ != CacheRead::RetainedPlans {
            return Err(invalid_data());
        }
        let owner = Context::read(io, &self.host, self.port).await?;
        D::AUTHORITY.admit(&owner)?;
        self.recipe.require_platform(&owner)?;
        let context = owner.completed(&owner)?;
        if self.focus.as_ref().is_some_and(|focus| !focus.owner.matches_context(&context)) {
            return Err(CollectionStop::SourceChanged.error());
        }
        admit(io, &owner).await?;
        let layout = self.recipe.layout(io, &self.budget, self.focus.as_ref().map(|focus| &focus.statement)).await?;
        self.observed = Some(ObservedCache { owner, layout, unread_counts: Vec::new() });
        Ok(CacheHeader { read: D::READ, context })
    }

    async fn begin<S: SqlServerSession>(&self, io: &mut S) -> Result<Option<StreamQuery>> {
        let original = self.original()?;
        let Some(layout) = &original.layout else { return Ok(None) };
        admit(io, &original.owner).await?;
        let row_limit = self.budget.max_snapshot_rows as usize + 1;
        Ok(Some(StreamQuery {
            sql: self.recipe.query(layout),
            parameters: self.recipe.parameters(layout, row_limit)?,
            row_limit,
        }))
    }
    fn decode(&mut self, rows: &[NativeRow]) -> Result<Vec<CacheRow>> {
        let ObservedCache { owner, layout, unread_counts } = self.observed.as_mut().ok_or_else(invalid_data)?;
        let layout = layout.as_mut().ok_or_else(invalid_data)?;
        D::AUTHORITY.check_rows(rows, owner)?;
        self.recipe.observe_batch(rows, layout)?;
        let target = owner.activity.database.clone().into();
        let partition = if self.focus.is_some() { SourcePartition::Target } else { owner.source_partition()? };
        let origin = || PlanInputOrigin::OriginalCapture { target: &target, partition: &partition };
        decode_rows(rows, unread_counts, |row| self.recipe.decode(row, layout, origin()))
    }
    async fn recheck<S: SqlServerSession>(&self, io: &mut S) -> Result<SnapshotRecheck<Infallible>> {
        let original = self.original()?;
        if let Some(layout) = &original.layout {
            self.recipe.recheck(io, layout).await?;
        }
        let before = &original.owner;
        let after = before.recheck(io, &self.host, self.port).await?;
        if !D::AUTHORITY.confirms(before, &after) {
            return Ok(SnapshotRecheck::changed());
        }
        let context = before.completed(&after)?;
        let initial = before.completed(before)?;
        let matches = match &self.focus {
            Some(focus) => focus.owner.matches_context(&context),
            None => initial.target == context.target && initial.partition == context.partition,
        };
        if !matches {
            return Err(CollectionStop::SourceChanged.error());
        }
        let source = D::READ.source().into();
        let scope = if original.layout.is_none() {
            SnapshotScope::NotApplicable { source }
        } else {
            SnapshotScope::Available {
                source,
                complete: context.partition.is_qualified() && before.database_wide && after.database_wide,
                error_code: None,
                unread_counts: original.unread_counts.clone(),
                part: None,
            }
        };
        Ok(SnapshotRecheck {
            settings_context: None,
            unchanged: true,
            observed_until: context.observed_until.clone(),
            execution: self.focus.as_ref().map(|_| Box::new(context)),
            scopes: vec![scope],
        })
    }
}

/// A read of the plan cache, and the statement whose plan is wanted when it isn't all of them.
pub struct CacheRequest {
    pub read: CacheRead,
    pub focus: Option<CacheFocus>,
}
impl StreamRequest for CacheRequest {
    type Header = CacheHeader;
    type Row = CacheRow;
    fn declare<H: StreamHolder<CacheHeader, CacheRow>>(self, opening: Opening, holder: H) -> H::Held {
        let Opening { budget, host, port, .. } = opening;
        let Self { read, focus } = self;
        macro_rules! hold {
            ($recipe:expr) => {
                holder.hold(CacheCapture::new($recipe, budget, focus, host, port))
            };
        }
        match read {
            CacheRead::StatementGrants => hold!(grants::Grants),
            CacheRead::Runtime => hold!(cached_runtime::CachedRuntime),
            CacheRead::Definitions => hold!(cached_definitions::CachedDefinitions),
            CacheRead::RetainedPlans => hold!(retained_definitions::RetainedPlans),
        }
    }
}
