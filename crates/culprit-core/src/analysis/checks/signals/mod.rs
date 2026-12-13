//! Checks on signals beyond time and reads. Per query: runs that fail or time out, planning and JIT time, log volume,
//! lock time and result size. Per server: slow storage, connection churn, replica lag. Per object: row-lock and
//! last-page contention on indexes, constraints the optimizer can't trust, missing histograms, non-HOT updates and
//! table bloat. Pure functions of the snapshot; each says plainly what its engine measures.

pub(crate) use crate::analysis::support::{
    check_monitoring_query, check_queries_touching, log_lock_waits, query_handle_of,
};
pub(crate) use crate::{Finding, QueryStat, SnapshotDraft as Snapshot};
pub(crate) use culprit_check_kit::statement_handle::{first_verb, names_table};
#[cfg(test)]
pub(crate) use culprit_model::Severity;
pub(crate) use culprit_model::engine_access::EngineAccess;
pub(crate) use culprit_model::finding::{Category, CheckInfo};
pub(crate) use culprit_model::sql::main_statement;
pub(crate) use culprit_model::t;
#[cfg(test)]
pub(crate) use culprit_model::{FileKind, resources::FileIo};

pub(crate) mod big_result;
pub(crate) mod connection_churn;
pub(crate) mod failing_query;
pub(crate) mod large_rows;
pub(crate) mod lock_time;
pub(crate) mod log_volume;
pub(crate) mod operational_errors;
pub(crate) mod planning_time;
pub(crate) mod replica_lag;
pub(crate) mod sequence_capacity;
pub(crate) mod slow_storage;
#[cfg(test)]
mod tests;
pub(crate) mod untrusted_constraint;

pub(crate) use crate::analysis::checks::mssql::hot_rows::HotRowsCheck;
pub(crate) use crate::analysis::checks::mssql::last_page_insert::LastPageInsertCheck;
pub(crate) use crate::analysis::checks::mssql::lock_escalations::LockEscalationsCheck;
pub(crate) use crate::analysis::checks::mysql::missing_histogram::MissingHistogramCheck;
pub(crate) use crate::analysis::checks::postgres::hot_updates::HotUpdatesCheck;
pub(crate) use crate::analysis::checks::postgres::jit_overhead::JitOverheadCheck;
pub(crate) use crate::analysis::checks::postgres::table_bloat::TableBloatCheck;
pub(crate) use big_result::BigResultCheck;
pub(crate) use connection_churn::ConnectionChurnCheck;
pub(crate) use failing_query::FailingQueryCheck;
pub(crate) use large_rows::LargeRowsCheck;
#[cfg(test)]
pub(crate) use large_rows::restate_large_rows;
pub(crate) use lock_time::LockTimeCheck;
pub(crate) use log_volume::LogVolumeCheck;
pub(crate) use planning_time::{PlanningTimeCheck, comparable_planning_time};
pub(crate) use replica_lag::ReplicaLagCheck;
pub(crate) use slow_storage::SlowStorageCheck;
pub(crate) use untrusted_constraint::UntrustedConstraintCheck;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &[
    &crate::analysis::checks::mssql::storage_capacity::StorageCapacityCheck,
    &crate::analysis::checks::mssql::log_reuse_blocked::LogReuseBlockedCheck,
    &sequence_capacity::SequenceCapacityCheck,
    &operational_errors::OperationalErrorsCheck,
    &crate::analysis::checks::mysql::cluster_health::ClusterHealthCheck,
    &crate::engines::sqlite::WAL_CHECK,
    &FailingQueryCheck,
    &PlanningTimeCheck,
    &JitOverheadCheck,
    &LogVolumeCheck,
    &LockTimeCheck,
    &BigResultCheck,
    &HotRowsCheck,
    &LockEscalationsCheck,
    &LastPageInsertCheck,
    &UntrustedConstraintCheck,
    &MissingHistogramCheck,
    &HotUpdatesCheck,
    &TableBloatCheck,
    &LargeRowsCheck,
    &SlowStorageCheck,
    &ConnectionChurnCheck,
    &ReplicaLagCheck,
];

#[cfg(test)]
pub(crate) fn test_access(snapshot: &Snapshot) -> EngineAccess {
    EngineAccess::admitted(culprit_portable_roster::builtin_roster().require(&snapshot.server.engine).unwrap())
}

pub(crate) fn lock_ms(q: &QueryStat) -> f64 {
    q.observed_wait_ms(culprit_model::waits::WaitClass::Lock).unwrap_or(0.0)
}

/// The metric `lock-escalations` (and `hot-rows`) report escalations under; the digest reads it back.
pub(crate) const ESCALATIONS_METRIC: &str = culprit_model::key!("check.lock_escalations.metric.escalations");
