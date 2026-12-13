//! Pressure checks: memory grants, compile load, worker and connection limits, open transactions that hold cleanup
//! back, results the application reads slowly, cloud tier limits, forced checkpoints and row-lock waits. Pure functions
//! of the snapshot's waits, pressure signals and resource samples.

pub(crate) use crate::analysis::support::app_queries_in;
pub(crate) use crate::{Finding, Pressure, SnapshotDraft as Snapshot};
pub(crate) use culprit_check_kit::settings::parse_epoch_seconds;
#[cfg(test)]
pub(crate) use culprit_model::finding::Confidence;
pub(crate) use culprit_model::finding::{Category, CheckInfo};
#[cfg(test)]
pub(crate) use culprit_model::waits::WaitClass;
pub(crate) use culprit_model::{
    engine_access::EngineAccess,
    resources::{SignalStatus, SignalUnit},
};
pub(crate) use culprit_model::{format, t};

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
pub(crate) use crate::analysis::checks::mssql::compile_pressure::CompilePressureCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::compile_pressure::compile_pressure;
pub(crate) use crate::analysis::checks::mssql::compile_queue::CompileQueueCheck;
pub(crate) use crate::analysis::checks::mssql::memory_grant::MemoryGrantCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::memory_grant::memory_grant;
pub(crate) use crate::analysis::checks::mssql::memory_queue::MemoryQueueCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::memory_queue::memory_queue;
pub(crate) use crate::analysis::checks::mssql::sync_stats_refresh::SyncStatsRefreshCheck;
pub(crate) use crate::analysis::checks::mssql::tier_limit::TierLimitCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::tier_limit::tier_limit;
pub(crate) use crate::analysis::checks::mysql::row_lock_waits::RowLockWaitsCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mysql::row_lock_waits::row_lock_waits;
pub(crate) use crate::analysis::checks::postgres::checkpoint_pressure::CheckpointPressureCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::postgres::checkpoint_pressure::checkpoint_pressure;
pub(crate) use held_cleanup::HeldCleanupCheck;
#[cfg(test)]
pub(crate) use held_cleanup::held_cleanup;
pub(crate) use network_wait::NetworkWaitCheck;
#[cfg(test)]
pub(crate) use network_wait::network_wait;
pub(crate) use worker_pressure::WorkerPressureCheck;
#[cfg(test)]
pub(crate) use worker_pressure::worker_pressure;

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
    let key = culprit_model::MetricKey::parse(key).ok()?;
    pressure(snapshot)?.signal(&key).map(|s| s.value)
}

/// Normalize counters and their periods before checks; queue/cleanup grades then follow the final findings.
pub(crate) use health::{grade_findings, grade_on_evidence_in};

pub(crate) fn graded_declarations() -> [&'static culprit_check_kit::CheckDecl; 4] {
    [
        &worker_pressure::DECLARATION,
        &held_cleanup::DECLARATION,
        &crate::analysis::checks::mssql::memory_queue::DECLARATION,
        &crate::analysis::checks::mssql::compile_queue::DECLARATION,
    ]
}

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
    (hours.filter(|h| *h >= culprit_model::workload::RATE_MIN_HOURS), windowed)
}
