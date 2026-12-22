//! Account for the setup query and bind replication to an owned native session.
use crate::{
    conn::Pool,
    read::{FrozenReader, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::replication::{ReplicationFrame, reads::capture::Capture};
use culprit_protocol::CollectionBudget;
#[cfg(test)]
use culprit_protocol::{CollectionStop, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::REPLICATION, caller)
}

pub type ReplicationCapture = Box<dyn NativeFrozenCapture<Frame = ReplicationFrame, Work = crate::SourceReadMetrics>>;
pub(crate) fn open(
    pool: Arc<Pool>,
    requested: &CollectionBudget,
    profile: Option<culprit_read::NativeProfileGuard>,
    host: String,
    port: u16,
) -> Result<ReplicationCapture> {
    let budget = bounded_budget(requested);
    let limit = budget.max_snapshot_rows as usize;
    let io = ReadSession::bounded_collection(pool, requested, budget, profile)?;
    Ok(Box::new(FrozenReader::bind(io, Capture::new(limit, host, port))))
}

#[cfg(any(test, feature = "native-test-support"))]
type Reader<R> = FrozenReader<R, Capture>;

#[cfg(any(test, feature = "native-test-support"))]
mod native_tests;
#[cfg(feature = "native-test-support")]
pub use native_tests::{ReplicationQualificationHost, run_replication_qualification};
#[cfg(test)]
mod tests;
