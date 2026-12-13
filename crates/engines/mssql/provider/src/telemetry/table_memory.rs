//! Bind the reader budget and object declaration to an owned native session.
use crate::{
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::reads::table_memory::capture::Capture;
use culprit_mssql_knowledge::operations::table_memory::TableMemoryFrame;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::CollectionBudget;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::TABLE_MEMORY, requested)
}
pub type TableMemoryCapture = Box<dyn NativeFrozenCapture<Frame = TableMemoryFrame, Work = crate::SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    target: MssqlObjectIdentity,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<TableMemoryCapture> {
    let io = ReadSession::collection(pool, bounded_budget(budget))?;
    Ok(from_reader(io, target, host, port))
}

fn from_reader<R: NativeRead + 'static>(
    io: R,
    target: MssqlObjectIdentity,
    host: String,
    port: u16,
) -> TableMemoryCapture {
    Box::new(FrozenReader::bind(io, Capture::new(target, host, port)))
}
