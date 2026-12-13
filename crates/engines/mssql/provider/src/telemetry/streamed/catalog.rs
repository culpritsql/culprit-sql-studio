//! Run a declared catalog read on the original bounded stream and report its work.
use crate::{
    conn::Pool,
    read::{NativeStreamRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::{
    capture::{CatalogHeader, CatalogRead, CatalogRow},
    reads::capture::CatalogCapture as CatalogDeclaration,
};
use culprit_protocol::CollectionBudget;
use culprit_read::NativePagedCapture;
use std::{convert::Infallible, sync::Arc};
const CATALOG_READER_QUERIES: u32 = 12;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(CATALOG_READER_QUERIES + ReadSession::SESSION_SETUP_QUERIES),
        ..requested.clone()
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
            Box::new(super::StreamReader::bind(io, CatalogDeclaration::new($recipe, budget, host, port)))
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
