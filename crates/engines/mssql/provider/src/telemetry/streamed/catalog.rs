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
use culprit_read::{NativePagedCapture, NativeProfileGuard};
use std::{convert::Infallible, sync::Arc};
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::CATALOG, requested)
}

pub fn read_budget(read: CatalogRead, requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(read.capture_limit(), requested)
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
    profile: Option<NativeProfileGuard>,
    host: String,
    port: u16,
) -> Result<CatalogCapture> {
    let bounded = read_budget(read, budget);
    let io = ReadSession::bounded_collection(pool, budget, bounded.clone(), profile)?;
    Ok(from_reader(io, read, bounded, host, port))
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
