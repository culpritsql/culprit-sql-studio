//! Bind operational frames to the pooled SQL Server session and original read approval.
#[cfg(test)]
use super::point;
use super::subject;
#[cfg(test)]
use crate::read::NativeRead;
use crate::{
    SourceReadMetrics,
    activity::ActivityApproval,
    conn::Pool,
    read::{FrozenReader, ReadSession},
};
use culprit_model::{Error, ErrorCode, Result};
#[cfg(test)]
use culprit_model::{StateSourceCoverage, time::canonical_time};
use culprit_mssql_knowledge::operations::{current::OperationalFrame, reads::current::Capture};
#[cfg(test)]
use culprit_mssql_knowledge::{
    catalog::database_properties::DATABASE_PROPERTIES_SOURCE, operations::current::OperationalPopulation,
    resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
};
use culprit_protocol::{CollectionBudget, CollectionSubject};
#[cfg(test)]
use culprit_protocol::{CollectionStop, NativeReadContext, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
#[cfg(test)]
mod database_counters;
#[cfg(test)]
mod local_operational;
pub(crate) mod pool_operational;
pub use pool_operational::bounded_budget as pool_operational_budget;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use pool_operational::pool_operational_fixture;
#[cfg(test)]
mod pool_current;
#[cfg(test)]
mod process_cpu;
#[cfg(test)]
mod settings;
#[cfg(test)]
mod suspect_pages;
#[cfg(test)]
mod wait_counters;

#[cfg(test)]
mod memory_failure_tests;
#[cfg(test)]
mod shared_tests;
#[cfg(test)]
pub(super) mod tests;

#[cfg(test)]
mod numa_node_tests;
pub fn operational_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(36),
        max_snapshot_rows: requested.max_snapshot_rows.min(512),
        page_rows: requested.page_rows.min(128),
        page_bytes: requested.page_bytes.min(256 * 1024),
        total_bytes: requested.total_bytes.min(4 * 1024 * 1024),
        max_pages: requested.max_pages.min(64),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(15_000),
        ..requested.clone()
    }
}

#[cfg(test)]
mod fixtures;
#[cfg(test)]
use crate::read::ReadError;
#[cfg(test)]
use culprit_model::{
    DatabaseIdentity, EngineId, FileKind, MeasurementScope, NativeIdentity, ResetMarker, SharedResourceIdentity,
    SharedResourceKind, SourceState, resources::FileScope, wire_leaves::valid_digest,
};
#[cfg(test)]
use culprit_protocol::{CollectionTarget, SourcePartition};
#[cfg(test)]
use fixtures::{NativeOperational, native_budget};
pub type OperationalCapture = Box<dyn NativeFrozenCapture<Frame = OperationalFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    subject: &CollectionSubject,
    caller: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<ActivityApproval>,
) -> Result<OperationalCapture> {
    subject::is_shared(subject)?;
    if profile.is_some() && operational_budget(caller) != *caller {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let budget =
        if pool_operational::is_pool(subject) { pool_operational_budget(caller) } else { operational_budget(caller) };
    let mut io = ReadSession::collection(pool, budget.clone())?;
    if let Some(profile) = &profile {
        io = io.with_profile(profile.guard().clone());
    }
    let declaration =
        Capture::new(subject.clone(), budget, host, port, profile.as_ref().map(ActivityApproval::binding));
    Ok(Box::new(FrozenReader::bind(io, declaration)))
}
