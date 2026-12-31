//! Read one cache layout, carry its statement witnesses and qualify the same physical owner at EOF.
use crate::plan_cache::runtime::CachedStatementIdentity;
use crate::{
    activity::reads::census_scope::CensusScope,
    dataset::LocalResourceRead,
    local_source::Context,
    plan_capture::{
        PlanInputOrigin,
        cache::{CacheFocus, CacheHeader, CacheRead, CacheRow, CacheSelection},
    },
    reads::PagesOfOneOwner,
    row::{NativeRow, RowError, decode_rows, invalid_data},
    session::{Opening, ReadError, SqlServerSession, StreamHolder, StreamQuery, StreamRequest, StreamTime},
    sql_parameter::{SqlParameter, limit_parameter},
};
use culprit_model::{
    Result, SourceFailure,
    coverage::{SourcePart, UnreadCount, WhyPartial},
};
use culprit_mssql_portable::reports::statements::Twins;
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionTarget, SnapshotRecheck, SnapshotScope, SourcePartition,
};
use std::{convert::Infallible, time::Duration};
pub mod cached_definitions;
pub mod retained_definitions;
pub mod statement_plans;
#[cfg(test)]
mod tests;
/// Cache plans carry a row-level database and role witness. Grant statistics are observed on Azure SQL Database, also if
/// its primary hides a part of who it is. Then they can't say that they are complete.
#[derive(Clone, Copy)]
pub enum CacheAuthority {
    StatementFrame,
    AzureDatabase,
}
impl CacheAuthority {
    fn admit(self, owner: &Context) -> Result<()> {
        match self {
            Self::StatementFrame => {
                owner.require_run()?;
                if !owner.source_partition()?.is_qualified() {
                    return Err(CollectionStop::SourceUnavailable.error());
                }
                Ok(())
            }
            Self::AzureDatabase => owner.require_azure(),
        }
    }
    /// `database` is the one that a row has to be of. A question about a whole server names it with each statement.
    fn check_rows(
        self,
        rows: &[NativeRow],
        owner: &Context,
        database: impl Fn(&NativeRow) -> Result<u32>,
    ) -> Result<()> {
        if matches!(self, Self::StatementFrame) {
            for row in rows {
                crate::plan_cache::reads::cached_statements::acquisition_frame::require_role(
                    row,
                    owner.activity.writable,
                )?;
                let database_id = crate::row::code::<u32>(row, "database_id")?;
                if database_id != database(row)? {
                    return Err(CollectionStop::SourceChanged.error());
                }
            }
        }
        Ok(())
    }
    fn confirms(self, before: &Context, after: &Context) -> bool {
        match self {
            Self::StatementFrame => before.same_source(after),
            Self::AzureDatabase => before.same_observed_source(after),
        }
    }
}

#[async_trait::async_trait]
pub trait CacheRecipe: Send + Sync {
    type Layout: Send + Sync;
    type Row: Send;
    const SOURCE: &'static str;
    const AUTHORITY: CacheAuthority = CacheAuthority::StatementFrame;
    fn require_platform(&self, _: &Context) -> Result<()> {
        Ok(())
    }
    async fn layout<R: SqlServerSession>(
        &self,
        reader: &mut R,
        budget: &CollectionBudget,
        selected: Option<&CacheSelection>,
    ) -> Result<Option<Self::Layout>>;
    fn query(&self, layout: &Self::Layout) -> String;
    fn parameters(&self, _: &Self::Layout, limit: usize) -> Result<Vec<SqlParameter>> {
        limit_parameter(limit)
    }
    /// What to ask next, or nothing when the source has nothing for this read.
    fn next(&self, layout: &Self::Layout, row_limit: usize) -> Result<Option<StreamQuery>> {
        let parameters = self.parameters(layout, row_limit)?;
        Ok(Some(StreamQuery { sql: self.query(layout), parameters, row_limit }))
    }
    fn decode(
        &self,
        row: &NativeRow,
        layout: &Self::Layout,
        origin: PlanInputOrigin<'_>,
    ) -> Result<Self::Row, RowError>;
    /// Whether a capture of all statements says whether their database is writable.
    fn records_role() -> bool;
    /// The name of a row that the cache can have twice. A question names each of its statements once.
    fn counted_statement(row: &mut Self::Row) -> Option<&mut CachedStatementIdentity>;
    /// The database that the question names for this row. `None` if the read has no question.
    fn asked_database(&self, _: &NativeRow, _: &Self::Layout) -> Result<Option<u32>> {
        Ok(None)
    }
    /// Whether it can answer for these statements alone.
    fn answers(_: &CacheSelection) -> bool {
        false
    }
    fn observe_batch(&self, _: &[NativeRow], _: &mut Self::Layout) -> Result<()> {
        Ok(())
    }
    /// Whether the capture has room for this row.
    fn keep(&self, _: &Self::Row, _: &mut Self::Layout) -> Result<bool> {
        Ok(true)
    }
    /// Whether another statement follows the one that just ended.
    fn advance(&self, _: &mut Self::Layout, _: StreamTime, _: &CollectionBudget) -> bool {
        false
    }
    /// Why the capture lacks something that it asked for and the source had.
    fn part(&self, _: &Self::Layout) -> Option<SourcePart> {
        None
    }
    async fn recheck<R: SqlServerSession>(&self, _: &mut R, _: &Self::Layout) -> Result<()> {
        Ok(())
    }
}
/// The texts and the types of the parameters are there from SQL Server 2016 on, and on every managed one.
fn require_type_schema(context: &Context) -> Result<()> {
    if crate::platform::supports_current_type_schema(context.activity.edition, context.activity.major) {
        return Ok(());
    }
    Err(culprit_model::Error::new(culprit_model::ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))
}
async fn admit(reader: &mut impl SqlServerSession, owner: &Context) -> Result<()> {
    if owner.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
        crate::resources::reads::admission::admit_resources(reader).await
    } else {
        crate::resources::reads::instance_admission::admit_instance_resources(reader).await
    }
    .map_err(ReadError::into_error)
}
fn is_pressure(error: &culprit_model::Error) -> bool {
    matches!(CollectionStop::from_error(error), CollectionStop::Pressure | CollectionStop::PressureUnavailable)
}
struct ObservedCache<L> {
    owner: Context,
    scope: CensusScope,
    target: CollectionTarget,
    layout: Option<L>,
    unread_counts: Vec<UnreadCount>,
    /// Another statement follows one that ended.
    goes_on: bool,
    twins: Twins,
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
impl<D: CacheRecipe> PagesOfOneOwner for CacheCapture<D> {
    fn answered_by() -> Option<LocalResourceRead> {
        D::records_role().then_some(LocalResourceRead::Measurement)
    }
    const LOOKS_FOR_HIDDEN_OBJECTS: bool = false;
}

#[async_trait::async_trait]
impl<D: CacheRecipe> crate::session::StreamDeclaration for CacheCapture<D> {
    type Header = CacheHeader;
    type Row = D::Row;
    async fn describe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<CacheHeader> {
        self.observed = None;
        if self.focus.as_ref().is_some_and(|focus| !D::answers(&focus.selected)) {
            return Err(invalid_data());
        }
        let owner = Context::read(io, &self.host, self.port).await?;
        match &self.focus {
            Some(focus) => owner.require_source(&focus.owner)?,
            None => D::AUTHORITY.admit(&owner)?,
        }
        self.recipe.require_platform(&owner)?;
        let scope = match &self.focus {
            Some(focus) => CensusScope::from_subject(&focus.owner.subject())?,
            None => CensusScope::Database,
        };
        let context = scope.native_context(&owner, &owner)?;
        if let Some(CacheFocus { selected: CacheSelection::Statements(statements), .. }) = &self.focus
            && let Some(connected) = scope.only_database(owner.database_id)
            && statements.iter().any(|statement| statement.database_id != connected)
        {
            // This database would answer that it doesn't have the statement, and another one may have it.
            return Err(invalid_data());
        }
        if self.focus.is_some() {
            owner.tell_approval(io, &context)?;
        }
        admit(io, &owner).await?;
        let layout = self.recipe.layout(io, &self.budget, self.focus.as_ref().map(|focus| &focus.selected)).await?;
        self.observed = Some(ObservedCache {
            owner,
            scope,
            target: context.target.clone(),
            layout,
            unread_counts: Vec::new(),
            goes_on: false,
            twins: Twins::default(),
        });
        Ok(CacheHeader { context })
    }

    async fn begin<S: SqlServerSession>(&self, io: &mut S) -> Result<Option<StreamQuery>> {
        let original = self.original()?;
        let Some(layout) = &original.layout else { return Ok(None) };
        let Some(query) = self.recipe.next(layout, self.budget.max_snapshot_rows as usize + 1)? else {
            return Ok(None);
        };
        match admit(io, &original.owner).await {
            // The rows that are already there stay, and the source says that they aren't all.
            Err(error) if original.goes_on && is_pressure(&error) => Ok(None),
            admitted => admitted.map(|()| Some(query)),
        }
    }
    fn decode(&mut self, rows: &[NativeRow]) -> Result<Vec<D::Row>> {
        let ObservedCache { owner, target, layout, unread_counts, twins, .. } =
            self.observed.as_mut().ok_or_else(invalid_data)?;
        let layout = layout.as_mut().ok_or_else(invalid_data)?;
        D::AUTHORITY
            .check_rows(rows, owner, |row| Ok(self.recipe.asked_database(row, layout)?.unwrap_or(owner.database_id)))?;
        self.recipe.observe_batch(rows, layout)?;
        let partition = if self.focus.is_some() { SourcePartition::Target } else { owner.source_partition()? };
        let origin = || PlanInputOrigin::OriginalCapture { target, partition: &partition };
        let mut kept = Vec::with_capacity(rows.len());
        for mut row in decode_rows(rows, unread_counts, |row| self.recipe.decode(row, layout, origin()))? {
            if self.recipe.keep(&row, layout)? {
                if let Some(statement) = D::counted_statement(&mut row) {
                    twins.number(statement)?;
                }
                kept.push(row);
            }
        }
        Ok(kept)
    }
    fn advance(&mut self, time: StreamTime) -> Option<Duration> {
        let ObservedCache { layout: Some(layout), goes_on, .. } = self.observed.as_mut()? else { return None };
        *goes_on = self.recipe.advance(layout, time, &self.budget);
        goes_on.then_some(Duration::ZERO)
    }
    async fn recheck<S: SqlServerSession>(&self, io: &mut S) -> Result<SnapshotRecheck<Infallible>> {
        let original = self.original()?;
        if let Some(layout) = &original.layout {
            self.recipe.recheck(io, layout).await?;
        }
        let before = &original.owner;
        let after = before.recheck(io, &self.host, self.port).await?;
        let is_same = match &self.focus {
            Some(_) => before.same_sessions(&after),
            None => D::AUTHORITY.confirms(before, &after),
        };
        if !is_same {
            return Ok(SnapshotRecheck::changed());
        }
        let context = original.scope.native_context(before, &after)?;
        let initial = before.completed(before)?;
        let hidden = before.hides(&after, &[], &context.partition)?;
        match &self.focus {
            Some(focus) => focus.owner.check_answer(&context, hidden.start())?,
            None if initial.target != context.target || initial.partition != context.partition => {
                return Err(CollectionStop::SourceChanged.error());
            }
            None => (),
        }
        let source = D::SOURCE.into();
        // An answer has just shown whose it is.
        let is_unplaced = !context.partition.is_qualified() && self.focus.is_none();
        let scope = match &original.layout {
            None => SnapshotScope::NotApplicable { source },
            Some(layout) => SnapshotScope::Available {
                source,
                failure: (!(before.database_wide && after.database_wide))
                    .then(|| SourceFailure::missing(crate::rights::STATE.named)),
                unread_counts: original.unread_counts.clone(),
                part: self
                    .recipe
                    .part(layout)
                    .or(is_unplaced.then_some(SourcePart::Because(WhyPartial::UnknownServer))),
                unread_texts: None,
                unread_use: None,
                other_members: None,
                unproven_right: None,
                unplaced: None,
                hidden_start: hidden.start().filter(|_| self.focus.is_some()).cloned().map(Box::new),
                server_started_at: None,
            },
        };
        Ok(SnapshotRecheck {
            settings_context: None,
            unchanged: true,
            observed_until: context.observed_until.clone(),
            execution: (self.focus.is_some() || D::records_role()).then(|| Box::new(context)),
            scopes: vec![scope],
        })
    }
}

/// A read of the plan cache, and the statements that are wanted when it isn't all of them.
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
            CacheRead::Definitions => hold!(cached_definitions::CachedDefinitions),
            CacheRead::StatementDefinitions => hold!(statement_plans::StatementPlans),
            CacheRead::RetainedPlans => hold!(retained_definitions::RetainedPlans),
        }
    }
}
