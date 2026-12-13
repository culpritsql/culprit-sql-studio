//! Bind the CDC or change-feed read to its original native session and settle it there.
use crate::{
    conn::Pool,
    read::{FrozenReader, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::operations::{
    change_capture::{ChangeCaptureFrame, MssqlChangeCaptureFamily},
    reads::change_capture::Capture,
};
use culprit_protocol::CollectionBudget;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::CHANGE_CAPTURE, requested)
}
pub type ChangeCapture = Box<dyn NativeFrozenCapture<Frame = ChangeCaptureFrame, Work = crate::SourceReadMetrics>>;
pub(crate) fn open(
    pool: Arc<Pool>,
    family: MssqlChangeCaptureFamily,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<ChangeCapture> {
    let budget = bounded_budget(budget);
    let capture = Capture::new(family, budget.max_snapshot_rows, host, port);
    let io = ReadSession::collection(pool, budget)?;
    Ok(Box::new(FrozenReader::bind(io, capture)))
}
#[cfg(test)]
mod tests;
