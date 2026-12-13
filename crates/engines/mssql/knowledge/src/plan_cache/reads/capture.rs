//! Read one cache layout, carry its statement witnesses and qualify the same physical owner at EOF.
use crate::{
    local_source::Context,
    plan_cache::runtime::CachedStatementContext,
    plan_capture::{
        PlanInputOrigin,
        cache::{CacheFocus, CacheHeader, CacheRead, CacheRow},
    },
    row::{NativeRow, invalid_data},
    session::{ReadError, SqlServerSession, StreamQuery},
    sql_parameter::{SqlParameter, limit_parameter},
};
use culprit_model::Result;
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
            Self::StatementFrame if !owner.is_qualified() || !owner.source_partition()?.is_qualified() => {
                Err(CollectionStop::SourceUnavailable.error())
            }
            Self::StatementFrame => Ok(()),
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
                let database_id =
                    u32::try_from(crate::row::integer(row, "database_id")?).map_err(|_| invalid_data())?;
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
    fn decode(&self, row: &NativeRow, layout: &Self::Layout, origin: PlanInputOrigin<'_>) -> Result<CacheRow>;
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
fn changed() -> SnapshotRecheck<Infallible> {
    SnapshotRecheck {
        settings_context: None,
        unchanged: false,
        execution: None,
        observed_until: String::new(),
        scopes: vec![],
    }
}

struct ObservedCache<L> {
    owner: Context,
    layout: Option<L>,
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
    pub async fn describe(&mut self, io: &mut impl SqlServerSession) -> Result<CacheHeader> {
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
        self.observed = Some(ObservedCache { owner, layout });
        Ok(CacheHeader { read: D::READ, context })
    }

    pub fn applicable(&self) -> Result<bool> {
        Ok(self.original()?.layout.is_some())
    }
    pub async fn begin(&self, io: &mut impl SqlServerSession) -> Result<Option<StreamQuery>> {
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
    pub fn decode(&mut self, rows: &[NativeRow]) -> Result<Vec<CacheRow>> {
        let ObservedCache { owner, layout } = self.observed.as_mut().ok_or_else(invalid_data)?;
        let layout = layout.as_mut().ok_or_else(invalid_data)?;
        D::AUTHORITY.check_rows(rows, owner)?;
        self.recipe.observe_batch(rows, layout)?;
        let target = owner.activity.database.clone().into();
        let partition = if self.focus.is_some() { SourcePartition::Target } else { owner.source_partition()? };
        rows.iter()
            .map(|row| {
                self.recipe.decode(
                    row,
                    layout,
                    PlanInputOrigin::OriginalCapture { target: &target, partition: &partition },
                )
            })
            .collect()
    }
    pub async fn recheck(&self, io: &mut impl SqlServerSession) -> Result<SnapshotRecheck<Infallible>> {
        let original = self.original()?;
        if let Some(layout) = &original.layout {
            self.recipe.recheck(io, layout).await?;
        }
        let before = &original.owner;
        let after = before.recheck(io, &self.host, self.port).await?;
        if !D::AUTHORITY.confirms(before, &after) {
            return Ok(changed());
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
