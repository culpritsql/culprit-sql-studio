//! Bind the reader budget and object declaration to an owned native session.
use crate::{
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::reads::columnstore_rowgroups::capture::Capture;
use culprit_mssql_knowledge::columnstore_rowgroups::{ColumnstoreFrame, MssqlColumnstoreTarget};
use culprit_protocol::CollectionBudget;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::COLUMNSTORE_ROWGROUPS, requested)
}
pub type ColumnstoreCapture = Box<dyn NativeFrozenCapture<Frame = ColumnstoreFrame, Work = crate::SourceReadMetrics>>;
pub(crate) fn open(
    pool: Arc<Pool>,
    target: MssqlColumnstoreTarget,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<ColumnstoreCapture> {
    let bounded = bounded_budget(budget);
    let io = ReadSession::collection(pool, bounded.clone())?;
    Ok(from_reader(io, target, bounded.max_snapshot_rows, host, port))
}
fn from_reader<R: NativeRead + 'static>(
    io: R,
    target: MssqlColumnstoreTarget,
    limit: u32,
    host: String,
    port: u16,
) -> ColumnstoreCapture {
    Box::new(FrozenReader::bind(io, Capture::new(target, limit, host, port)))
}
