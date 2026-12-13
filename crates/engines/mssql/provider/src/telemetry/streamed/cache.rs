//! Hold the selected cache, verify its statement witnesses at EOF, and recheck the same physical owner.
use crate::{
    conn::Pool,
    local_source::Context,
    read::{NativeRead, NativeStreamRead, Parameter, ReadError, ReadSession, invalid_data},
    value::Rec,
};
use culprit_model::Result;
use culprit_mssql_knowledge::{
    plan_cache::runtime::CachedStatementContext,
    plan_capture::{
        PlanInputOrigin,
        cache::{CacheFocus, CacheHeader, CacheRead, CacheRow},
    },
};
use culprit_protocol::{CollectionBudget, CollectionStop, SourcePartition, SourceShutdown};
use culprit_protocol::{SnapshotRecheck, SnapshotScope};
use culprit_read::{NativePagedCapture, NativeProfileGuard, ReadBatch};
use std::{convert::Infallible, sync::Arc};

/// Cache plans carry a row-level database and role witness. Grant statistics are observed on an Azure primary,
/// including partially identified sessions whose evidence cannot establish complete scope.
#[derive(Clone, Copy)]
pub(in crate::telemetry) enum CacheAuthority {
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
    fn check_rows(self, rows: &[Rec], owner: &Context) -> Result<()> {
        if matches!(self, Self::StatementFrame) {
            for row in rows {
                crate::cached_statements::acquisition_frame::require_role(row, owner.activity.writable)?;
                let database_id =
                    u32::try_from(crate::read::integer(row, "database_id")?).map_err(|_| invalid_data())?;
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
pub(in crate::telemetry) trait CacheRecipe: Send + Sync {
    type Layout: Send + Sync;
    const READ: CacheRead;
    const AUTHORITY: CacheAuthority = CacheAuthority::StatementFrame;
    fn require_platform(&self, _: &Context) -> Result<()> {
        Ok(())
    }
    async fn layout<R: NativeRead>(
        &self,
        reader: &mut R,
        budget: &CollectionBudget,
        selected: Option<&CachedStatementContext>,
    ) -> Result<Option<Self::Layout>>;
    fn query(&self, layout: &Self::Layout) -> String;
    fn parameters(&self, _: &Self::Layout, limit: usize) -> Result<Vec<Parameter>> {
        super::limit_parameter(limit)
    }
    fn decode(&self, row: &Rec, layout: &Self::Layout, origin: PlanInputOrigin<'_>) -> Result<CacheRow>;
    fn observe_batch(&self, _: &[Rec], _: &mut Self::Layout) -> Result<()> {
        Ok(())
    }
    async fn recheck<R: NativeRead>(&self, _: &mut R, _: &Self::Layout) -> Result<()> {
        Ok(())
    }
}
pub(in crate::telemetry) struct CacheReader<D: CacheRecipe, R> {
    pub(in crate::telemetry) io: R,
    recipe: D,
    budget: CollectionBudget,
    focus: Option<CacheFocus>,
    host: String,
    port: u16,
    owner: Option<Context>,
    layout: Option<D::Layout>,
}
impl<D: CacheRecipe, R> CacheReader<D, R> {
    pub(in crate::telemetry) fn new(
        recipe: D,
        io: R,
        budget: CollectionBudget,
        focus: Option<CacheFocus>,
        host: String,
        port: u16,
    ) -> Self {
        Self { io, recipe, budget, focus, host, port, owner: None, layout: None }
    }
}
async fn admit(reader: &mut impl NativeRead, owner: &Context) -> Result<()> {
    if owner.activity.edition == crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE {
        crate::resources::admit_resources(reader).await
    } else {
        crate::resources::admit_instance_resources(reader).await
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
#[async_trait::async_trait]
impl<D: CacheRecipe, R: NativeStreamRead> NativePagedCapture for CacheReader<D, R> {
    type Header = CacheHeader;
    type Row = CacheRow;
    type Settings = Infallible;
    type Work = crate::SourceReadMetrics;
    async fn describe(&mut self) -> Result<CacheHeader> {
        let owner = Context::read(&mut self.io, &self.host, self.port).await?;
        D::AUTHORITY.admit(&owner)?;
        self.recipe.require_platform(&owner)?;
        let context = owner.completed(&owner)?;
        if self.focus.as_ref().is_some_and(|focus| !focus.owner.matches_context(&context)) {
            return Err(CollectionStop::SourceChanged.error());
        }
        admit(&mut self.io, &owner).await?;
        self.layout =
            self.recipe.layout(&mut self.io, &self.budget, self.focus.as_ref().map(|focus| &focus.statement)).await?;
        self.owner = Some(owner);
        Ok(CacheHeader { read: D::READ, context })
    }
    async fn begin(&mut self) -> Result<()> {
        let Some(layout) = &self.layout else { return Ok(()) };
        admit(&mut self.io, self.owner.as_ref().ok_or_else(invalid_data)?).await?;
        let limit = self.budget.max_snapshot_rows as usize + 1;
        self.io
            .begin_stream(&self.recipe.query(layout), self.recipe.parameters(layout, limit)?, limit)
            .await
            .map_err(ReadError::into_error)
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<CacheRow>> {
        let Some(layout) = &mut self.layout else { return Ok(ReadBatch { rows: vec![], complete: true }) };
        let batch = self.io.next_batch().await.map_err(ReadError::into_error)?;
        let owner = self.owner.as_ref().ok_or_else(invalid_data)?;
        D::AUTHORITY.check_rows(&batch.rows, owner)?;
        self.recipe.observe_batch(&batch.rows, layout)?;
        let target = owner.activity.database.clone().into();
        let partition = if self.focus.is_some() { SourcePartition::Target } else { owner.source_partition()? };
        let rows = batch
            .rows
            .iter()
            .map(|row| {
                self.recipe.decode(
                    row,
                    layout,
                    PlanInputOrigin::OriginalCapture { target: &target, partition: &partition },
                )
            })
            .collect::<Result<_>>()?;
        Ok(ReadBatch { rows, complete: batch.complete })
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Infallible>> {
        if let Some(layout) = &self.layout {
            self.recipe.recheck(&mut self.io, layout).await?;
        }
        let before = self.owner.as_ref().ok_or_else(invalid_data)?;
        let after = before.recheck(&mut self.io, &self.host, self.port).await?;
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
        let scope = if self.layout.is_none() {
            SnapshotScope::NotApplicable { source }
        } else {
            SnapshotScope::Available {
                source,
                complete: context.partition.is_qualified() && before.database_wide && after.database_wide,
                error_code: None,
            }
        };
        self.io.finish_measurement().await.map_err(ReadError::into_error)?;
        Ok(SnapshotRecheck {
            settings_context: None,
            unchanged: true,
            observed_until: context.observed_until.clone(),
            execution: self.focus.as_ref().map(|_| Box::new(context)),
            scopes: vec![scope],
        })
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
pub type CacheCapture = Box<
    dyn NativePagedCapture<Header = CacheHeader, Row = CacheRow, Settings = Infallible, Work = crate::SourceReadMetrics>,
>;
pub(crate) fn open(
    pool: Arc<Pool>,
    read: CacheRead,
    budget: &CollectionBudget,
    focus: Option<CacheFocus>,
    profile: Option<NativeProfileGuard>,
    host: String,
    port: u16,
) -> Result<CacheCapture> {
    if read != CacheRead::RetainedPlans && (focus.is_some() || profile.is_some()) {
        return Err(invalid_data());
    }
    let mut io = ReadSession::collection(pool, budget.clone())?;
    if let Some(guard) = profile {
        io = io.with_profile(guard);
    }
    Ok(from_reader(io, read, budget, focus, host, port))
}
pub(super) fn from_reader(
    io: impl NativeStreamRead + 'static,
    read: CacheRead,
    budget: &CollectionBudget,
    focus: Option<CacheFocus>,
    host: String,
    port: u16,
) -> CacheCapture {
    use crate::telemetry::{
        cached_definitions::CachedDefinitions, cached_runtime::CachedRuntime, retained_definitions::RetainedPlans,
    };
    macro_rules! reader {
        ($recipe:expr) => {
            Box::new(CacheReader::new($recipe, io, budget.clone(), focus, host, port))
        };
    }
    match read {
        CacheRead::StatementGrants => reader!(crate::telemetry::grants::Grants),
        CacheRead::Runtime => reader!(CachedRuntime),
        CacheRead::Definitions => reader!(CachedDefinitions),
        CacheRead::RetainedPlans => reader!(RetainedPlans),
    }
}
