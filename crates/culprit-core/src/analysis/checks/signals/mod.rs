//! Checks on signals beyond time and reads. Per query: runs that fail or time out, planning and JIT time, log volume,
//! lock time and result size. Per server: slow storage, connection churn, replica lag. Per object: row-lock and
//! last-page contention on indexes, constraints the optimizer can't trust, missing histograms, non-HOT updates and
//! table bloat. Pure functions of the snapshot; each says plainly what its engine measures.

pub(crate) use crate::Finding;
#[cfg(test)]
pub(crate) use crate::SnapshotDraft as Snapshot;
pub(crate) use crate::analysis::support::log_lock_waits;
#[cfg(test)]
pub(crate) use culprit_model::Severity;
#[cfg(test)]
pub(crate) use culprit_model::engine_access::EngineAccess;

#[cfg(test)]
pub(crate) use culprit_model::{FileKind, resources::FileIo};

pub(crate) mod big_result;
pub(crate) mod connection_churn;
pub(crate) mod contention_share;
pub(crate) mod failing_query;
pub(crate) mod growing_work;
pub(crate) mod large_rows;
pub(crate) mod lock_time;
pub(crate) mod log_volume;
pub(crate) mod operational_errors;
pub(crate) mod planning_time;
pub(crate) mod repeated_wait;
pub(crate) mod replica_lag;
pub(crate) mod sampled_share;
pub(crate) mod sequence_capacity;
pub(crate) mod slow_storage;
#[cfg(test)]
mod tests;
pub(crate) mod untrusted_constraint;
pub(crate) mod work_share;

pub(crate) use crate::analysis::checks::mssql::hot_rows::HotRowsCheck;
pub(crate) use crate::analysis::checks::mssql::last_page_insert::LastPageInsertCheck;
pub(crate) use crate::analysis::checks::mssql::lock_escalations::LockEscalationsCheck;
pub(crate) use crate::analysis::checks::mysql::missing_histogram::MissingHistogramCheck;
pub(crate) use crate::analysis::checks::postgres::hot_updates::HotUpdatesCheck;
pub(crate) use crate::analysis::checks::postgres::jit_overhead::JitOverheadCheck;
pub(crate) use crate::analysis::checks::postgres::table_bloat::TableBloatCheck;
pub(crate) use big_result::BigResultCheck;
pub(crate) use connection_churn::ConnectionChurnCheck;
pub(crate) use contention_share::ContentionShareCheck;
pub(crate) use failing_query::FailingQueryCheck;
pub(crate) use growing_work::GrowingWorkCheck;
pub(crate) use large_rows::LargeRowsCheck;
#[cfg(test)]
pub(crate) use large_rows::restate_large_rows;
pub(crate) use lock_time::LockTimeCheck;
pub(crate) use log_volume::LogVolumeCheck;
pub(crate) use planning_time::PlanningTimeCheck;
pub(crate) use repeated_wait::RepeatedWaitCheck;
pub(crate) use replica_lag::ReplicaLagCheck;
pub(crate) use sampled_share::SampledShareCheck;
pub(crate) use slow_storage::SlowStorageCheck;
pub(crate) use untrusted_constraint::UntrustedConstraintCheck;
pub(crate) use work_share::WorkShareCheck;

#[cfg(test)]
pub(crate) fn test_access(snapshot: &Snapshot) -> EngineAccess {
    EngineAccess::admitted(culprit_portable_roster::builtin_roster().require(&snapshot.server.engine).unwrap())
}
