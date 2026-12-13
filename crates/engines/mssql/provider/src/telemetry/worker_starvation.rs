//! Bind worker acquisition and final owner checks to one held reader.
use crate::SourceReadMetrics;
use crate::conn::Pool;
use culprit_model::Result;
use culprit_mssql_knowledge::request_work::workers::{NativeWorkerStarvationPoint, WorkerReadScope};
use culprit_protocol::CollectionBudget;
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub type WorkerCapture = Box<dyn NativeFrozenCapture<Frame = NativeWorkerStarvationPoint, Work = SourceReadMetrics>>;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::read::ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::activity::reads::held::telemetry::resources::worker_budget(requested),
    )
}
pub(crate) fn open(
    pool: Arc<Pool>,
    expected: WorkerReadScope,
    requested: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<WorkerCapture> {
    let budget = bounded_budget(requested);
    budget.validate()?;
    let reader = super::held::open(pool, requested, budget, host, port, profile)?;
    Ok(Box::new(super::held::Reader::new(reader, expected)))
}
#[cfg(test)]
use crate::activity::{ActivityReader, IdentityDetail, ReadOptions};
#[cfg(test)]
use crate::read::ReadSession;
#[cfg(test)]
use culprit_protocol::SourceShutdown;
#[cfg(test)]
type WorkerReader<R> = super::held::Reader<R, WorkerReadScope>;

#[cfg(test)]
pub(super) mod tests;
