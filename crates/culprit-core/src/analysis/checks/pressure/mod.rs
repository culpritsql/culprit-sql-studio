//! Pressure checks: memory grants, compile load, worker and connection limits, open transactions that hold cleanup
//! back, results the application reads slowly, cloud tier limits, forced checkpoints and row-lock waits. Pure functions
//! of the snapshot's waits, pressure signals and resource samples.

pub(crate) use crate::analysis::support::{app_queries_in, counted, finding, parse_epoch_seconds, request_memory};
#[cfg(test)]
pub(crate) use crate::waits::category_key;
pub(crate) use crate::{EngineAccess, Finding, Pressure, SignalStatus, SignalUnit, SnapshotDraft as Snapshot};
#[cfg(test)]
pub(crate) use culprit_model::finding::Confidence;
pub(crate) use culprit_model::finding::{Category, CheckInfo};
pub(crate) use culprit_model::{Severity, format, key, t};

pub(crate) mod health;
pub(crate) mod held_cleanup;
pub(crate) mod kit;
pub(crate) mod network_wait;
#[cfg(test)]
mod resource_accounting_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod words;
pub(crate) mod worker_pressure;

pub(crate) use crate::analysis::checks::mssql::compilation_policy::CompilationPolicyCheck;
pub use crate::analysis::checks::mssql::compilation_policy::compilation_policy_info;
pub(crate) use crate::analysis::checks::mssql::compile_pressure::CompilePressureCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::compile_pressure::compile_pressure;
pub use crate::analysis::checks::mssql::compile_pressure::compile_pressure_info;
pub(crate) use crate::analysis::checks::mssql::compile_queue::CompileQueueCheck;
pub use crate::analysis::checks::mssql::compile_queue::compile_queue_info;
pub(crate) use crate::analysis::checks::mssql::memory_grant::MemoryGrantCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::memory_grant::memory_grant;
pub use crate::analysis::checks::mssql::memory_grant::memory_grant_info;
pub(crate) use crate::analysis::checks::mssql::memory_queue::MemoryQueueCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::memory_queue::memory_queue;
pub use crate::analysis::checks::mssql::memory_queue::memory_queue_info;
pub(crate) use crate::analysis::checks::mssql::sync_stats_refresh::SyncStatsRefreshCheck;
pub use crate::analysis::checks::mssql::sync_stats_refresh::sync_stats_refresh_info;
pub(crate) use crate::analysis::checks::mssql::tier_limit::TierLimitCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::tier_limit::tier_limit;
pub use crate::analysis::checks::mssql::tier_limit::tier_limit_info;
pub(crate) use crate::analysis::checks::mysql::row_lock_waits::RowLockWaitsCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mysql::row_lock_waits::row_lock_waits;
pub use crate::analysis::checks::mysql::row_lock_waits::row_lock_waits_info;
pub(crate) use crate::analysis::checks::postgres::checkpoint_pressure::CheckpointPressureCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::postgres::checkpoint_pressure::checkpoint_pressure;
pub use crate::analysis::checks::postgres::checkpoint_pressure::checkpoint_pressure_info;
pub(crate) use held_cleanup::HeldCleanupCheck;
#[cfg(test)]
pub(crate) use held_cleanup::held_cleanup;
pub use held_cleanup::held_cleanup_info;
pub(crate) use network_wait::NetworkWaitCheck;
#[cfg(test)]
pub(crate) use network_wait::network_wait;
pub use network_wait::network_wait_info;
pub(crate) use worker_pressure::WorkerPressureCheck;
#[cfg(test)]
pub(crate) use worker_pressure::worker_pressure;
pub use worker_pressure::worker_pressure_info;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &[
    &MemoryGrantCheck,
    &MemoryQueueCheck,
    &CompilePressureCheck,
    &CompileQueueCheck,
    &CompilationPolicyCheck,
    &SyncStatsRefreshCheck,
    &WorkerPressureCheck,
    &HeldCleanupCheck,
    &NetworkWaitCheck,
    &TierLimitCheck,
    &CheckpointPressureCheck,
    &RowLockWaitsCheck,
];

/// A minute of waiting an hour: below it, a share of waiting is a share of very little.
#[cfg(test)]
pub(crate) const MINUTE_MS: f64 = 60_000.0;

pub(crate) fn pressure(snapshot: &Snapshot) -> Option<&Pressure> {
    snapshot.pressure.as_ref()
}

pub(crate) fn signal(snapshot: &Snapshot, key: &str) -> Option<f64> {
    pressure(snapshot)?.signal(key).map(|s| s.value)
}

/// Normalize counters and their periods before checks; queue/cleanup grades then follow the final findings.
pub(crate) use health::{grade_findings, grade_on_evidence_in};

/// How long the database-level waits (`snapshot.waits`) cover, and whether that is a measured window (Query Store's
/// intervals) rather than totals since the server started. `None` when unknown or under an hour.
pub(crate) fn waits_window(snapshot: &Snapshot, access: EngineAccess) -> (Option<f64>, bool) {
    let windowed = access.profile().rounds_windowed_workload_to_intervals()
        && app_queries_in(snapshot, access).any(|q| q.waits.iter().any(|w| w.wait_ms.is_some_and(|ms| ms > 0.0)));
    let hours = if windowed {
        snapshot.workload.as_ref().and_then(|w| w.measurement_hours())
    } else {
        pressure(snapshot).and_then(|p| p.uptime_hours)
    };
    (hours.filter(|h| *h >= crate::RATE_MIN_HOURS), windowed)
}
