//! Bind the selected statement to one profile and one held connection.
use crate::SourceReadMetrics;
use crate::conn::Pool;
use culprit_model::Result;
use culprit_mssql_knowledge::request_work::execution_profile::{NativeExecutionFocus, NativeExecutionPoint};
use culprit_protocol::CollectionBudget;
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub type ExecutionProfileCapture =
    Box<dyn NativeFrozenCapture<Frame = Box<NativeExecutionPoint>, Work = SourceReadMetrics>>;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::CURRENT_EXECUTION_PROFILE, requested)
}
pub(crate) fn open(
    pool: Arc<Pool>,
    focus: NativeExecutionFocus,
    budget: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<ExecutionProfileCapture> {
    let reader = super::held::open(pool, budget, bounded_budget(budget), host, port, profile)?;
    Ok(Box::new(super::held::Reader::new(reader, focus)))
}
#[cfg(test)]
use crate::activity::{ActivityReader, IdentityDetail, ReadOptions};
#[cfg(test)]
use crate::read::{NativeRead, ReadSession};
#[cfg(test)]
use culprit_protocol::SourceShutdown;
#[cfg(test)]
type Reader<R> = super::held::Reader<R, NativeExecutionFocus>;

#[cfg(test)]
pub(super) mod tests;
