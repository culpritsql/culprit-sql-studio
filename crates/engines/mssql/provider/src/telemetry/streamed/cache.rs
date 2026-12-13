//! Open a single bounded stream and settle its native work after the declaration verifies the owner.
use crate::{
    conn::Pool,
    read::{NativeStreamRead, ReadError, ReadSession, invalid_data},
};
use culprit_model::Result;
use culprit_mssql_knowledge::{
    plan_cache::reads::capture::{CacheCapture as CacheDeclaration, CacheRecipe},
    plan_capture::cache::{CacheFocus, CacheHeader, CacheRead, CacheRow},
};
use culprit_protocol::{CollectionBudget, SnapshotRecheck, SourceShutdown};
use culprit_read::{NativePagedCapture, NativeProfileGuard, ReadBatch};
use std::{convert::Infallible, sync::Arc};
struct CacheReader<D: CacheRecipe, R> {
    io: R,
    declaration: CacheDeclaration<D>,
}
impl<D: CacheRecipe, R> CacheReader<D, R> {
    fn new(recipe: D, io: R, budget: CollectionBudget, focus: Option<CacheFocus>, host: String, port: u16) -> Self {
        Self { io, declaration: CacheDeclaration::new(recipe, budget, focus, host, port) }
    }
}
#[async_trait::async_trait]
impl<D: CacheRecipe, R: NativeStreamRead> NativePagedCapture for CacheReader<D, R> {
    type Header = CacheHeader;
    type Row = CacheRow;
    type Settings = Infallible;
    type Work = crate::SourceReadMetrics;

    async fn describe(&mut self) -> Result<CacheHeader> {
        self.declaration.describe(&mut self.io).await
    }
    async fn begin(&mut self) -> Result<()> {
        if let Some(query) = self.declaration.begin(&mut self.io).await? {
            self.io.begin_read(query).await.map_err(ReadError::into_error)?;
        }
        Ok(())
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<CacheRow>> {
        if !self.declaration.applicable()? {
            return Ok(ReadBatch { rows: vec![], complete: true });
        }
        let batch = self.io.next_batch().await.map_err(ReadError::into_error)?;
        let rows = self.declaration.decode(&batch.rows)?;
        Ok(ReadBatch { rows, complete: batch.complete })
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Infallible>> {
        let result = self.declaration.recheck(&mut self.io).await?;
        if result.unchanged {
            self.io.finish_measurement().await.map_err(ReadError::into_error)?;
        }
        Ok(result)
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
    use culprit_mssql_knowledge::plan_cache::reads::capture::{
        cached_definitions::CachedDefinitions, cached_runtime::CachedRuntime, grants::Grants,
        retained_definitions::RetainedPlans,
    };
    macro_rules! reader {
        ($recipe:expr) => {
            Box::new(CacheReader::new($recipe, io, budget.clone(), focus, host, port))
        };
    }
    match read {
        CacheRead::StatementGrants => reader!(Grants),
        CacheRead::Runtime => reader!(CachedRuntime),
        CacheRead::Definitions => reader!(CachedDefinitions),
        CacheRead::RetainedPlans => reader!(RetainedPlans),
    }
}
