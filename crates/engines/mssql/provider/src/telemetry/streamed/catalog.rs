//! Run a declared catalog read on the original bounded stream and report its work.
use crate::{
    conn::Pool,
    read::{NativeStreamRead, ReadError, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::{
    capture::{CatalogHeader, CatalogRead, CatalogRow},
    reads::capture::{CatalogCapture as CatalogDeclaration, CatalogRecipe},
};
use culprit_protocol::{CollectionBudget, SnapshotRecheck, SourceShutdown};
use culprit_read::{NativePagedCapture, ReadBatch};
use std::{convert::Infallible, sync::Arc};
const CATALOG_READER_QUERIES: u32 = 12;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(CATALOG_READER_QUERIES + ReadSession::SESSION_SETUP_QUERIES),
        ..requested.clone()
    }
}

pub(in crate::telemetry) struct CatalogReader<D: CatalogRecipe, R> {
    pub(in crate::telemetry) io: R,
    declaration: CatalogDeclaration<D>,
}
impl<D: CatalogRecipe, R> CatalogReader<D, R> {
    pub(in crate::telemetry) fn new(recipe: D, io: R, budget: CollectionBudget, host: String, port: u16) -> Self {
        Self { io, declaration: CatalogDeclaration::new(recipe, budget, host, port) }
    }
}
#[async_trait::async_trait]
impl<D: CatalogRecipe, R: NativeStreamRead> NativePagedCapture for CatalogReader<D, R> {
    type Header = CatalogHeader;
    type Row = CatalogRow;
    type Settings = Infallible;
    type Work = crate::SourceReadMetrics;

    async fn describe(&mut self) -> Result<CatalogHeader> {
        self.declaration.describe(&mut self.io).await
    }
    async fn begin(&mut self) -> Result<()> {
        let query = self.declaration.begin(&mut self.io).await?;
        self.io.begin_read(query).await.map_err(ReadError::into_error)
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<CatalogRow>> {
        let batch = self.io.next_batch().await.map_err(ReadError::into_error)?;
        let rows = self.declaration.decode(&batch.rows)?;
        Ok(ReadBatch { rows, complete: batch.complete })
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Infallible>> {
        self.declaration.recheck(&mut self.io).await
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
pub type CatalogCapture = Box<
    dyn NativePagedCapture<
            Header = CatalogHeader,
            Row = CatalogRow,
            Settings = Infallible,
            Work = crate::SourceReadMetrics,
        >,
>;
pub(crate) fn open(
    pool: Arc<Pool>,
    read: CatalogRead,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<CatalogCapture> {
    let budget = bounded_budget(budget);
    let io = ReadSession::collection(pool, budget.clone())?;
    Ok(from_reader(io, read, budget, host, port))
}
pub(super) fn from_reader(
    io: impl NativeStreamRead + 'static,
    read: CatalogRead,
    budget: CollectionBudget,
    host: String,
    port: u16,
) -> CatalogCapture {
    use culprit_mssql_knowledge::catalog::reads::capture::{
        check_constraints, columns, foreign_keys, index_operations, indexes, objects, partitions, statistics, tables,
        triggers,
    };
    macro_rules! reader {
        ($recipe:expr) => {
            Box::new(CatalogReader::new($recipe, io, budget, host, port))
        };
    }
    match read {
        CatalogRead::Tables => reader!(tables::Tables),
        CatalogRead::Indexes => reader!(indexes::Indexes),
        CatalogRead::IndexOperations => reader!(index_operations::IndexOperations),
        CatalogRead::Statistics => reader!(statistics::Statistics),
        CatalogRead::Columns => reader!(columns::Columns),
        CatalogRead::CheckConstraints => reader!(check_constraints::CheckConstraints),
        CatalogRead::ForeignKeys => reader!(foreign_keys::ForeignKeys),
        CatalogRead::Objects => reader!(objects::Objects),
        CatalogRead::Triggers => reader!(triggers::Triggers),
        CatalogRead::Partitions => reader!(partitions::Partitions),
    }
}
