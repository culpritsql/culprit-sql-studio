//! Bind the reader budget and object declaration to an owned native session.
use crate::{
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::reads::full_text_populations::capture::Capture;
use culprit_mssql_knowledge::operations::full_text_populations::{
    FullTextPopulationFrame, MssqlFullTextPopulationTarget,
};
use culprit_protocol::CollectionBudget;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::FULL_TEXT_POPULATIONS, requested)
}
pub type FullTextPopulationCapture =
    Box<dyn NativeFrozenCapture<Frame = FullTextPopulationFrame, Work = crate::SourceReadMetrics>>;
pub(crate) fn open(
    pool: Arc<Pool>,
    target: MssqlFullTextPopulationTarget,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<FullTextPopulationCapture> {
    let bounded = bounded_budget(budget);
    let io = ReadSession::collection(pool, bounded.clone())?;
    Ok(from_reader(io, target, bounded.max_snapshot_rows, host, port))
}
fn from_reader<R: NativeRead + 'static>(
    io: R,
    target: MssqlFullTextPopulationTarget,
    limit: u32,
    host: String,
    port: u16,
) -> FullTextPopulationCapture {
    Box::new(FrozenReader::bind(io, Capture::new(target, limit, host, port)))
}
#[cfg(test)]
use crate::local_source::Context;
#[cfg(test)]
use culprit_mssql_knowledge::catalog::reads::full_text_populations::capture::{self, require_owner};
#[cfg(test)]
use culprit_protocol::CollectionStop;
#[cfg(test)]
fn reader_budget(requested: &CollectionBudget) -> Result<CollectionBudget> {
    ReadSession::budget_after_setup(bounded_budget(requested))
}

#[cfg(test)]
mod tests;
