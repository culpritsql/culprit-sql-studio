//! Pressure checks: memory grants, compile load, worker and connection limits, open transactions that hold cleanup
//! back, results the application reads slowly, cloud tier limits, forced checkpoints and row-lock waits. Pure functions
//! of the snapshot's waits, pressure signals and resource samples.

#[cfg(test)]
pub(crate) use crate::Check;
pub(crate) use crate::analysis::support::*;
pub(crate) use crate::waits::category_key;
pub(crate) use crate::{
    CleanupHolder, EngineAccess, Finding, Pressure, QueryStat, SignalStatus, SignalUnit, SnapshotDraft as Snapshot,
    TransactionActivity,
};
pub(crate) use culprit_model::finding::{Category, CheckInfo, Confidence, SubjectKind};
pub(crate) use culprit_model::{Fix, Severity, Unit, format, key, t};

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

pub use crate::analysis::checks::mssql::compilation_policy::*;
pub use crate::analysis::checks::mssql::compile_pressure::*;
pub use crate::analysis::checks::mssql::compile_queue::*;
pub use crate::analysis::checks::mssql::memory_grant::*;
pub use crate::analysis::checks::mssql::memory_queue::*;
pub use crate::analysis::checks::mssql::sync_stats_refresh::*;
pub use crate::analysis::checks::mssql::tier_limit::*;
pub use crate::analysis::checks::mysql::row_lock_waits::*;
pub use crate::analysis::checks::postgres::checkpoint_pressure::*;
pub use held_cleanup::*;
pub use network_wait::*;
pub use worker_pressure::*;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &{
    use super::BuiltinCheck::{Kit, Legacy};
    [
        Legacy(&MemoryGrantCheck),
        Legacy(&MemoryQueueCheck),
        Legacy(&CompilePressureCheck),
        Legacy(&CompileQueueCheck),
        Legacy(&CompilationPolicyCheck),
        Legacy(&SyncStatsRefreshCheck),
        Kit(&WorkerPressureCheck),
        Legacy(&HeldCleanupCheck),
        Legacy(&NetworkWaitCheck),
        Legacy(&TierLimitCheck),
        Kit(&CheckpointPressureCheck),
        Legacy(&RowLockWaitsCheck),
    ]
};

/// A minute of waiting an hour: below it, a share of waiting is a share of very little.
pub(crate) const MINUTE_MS: f64 = 60_000.0;

pub(crate) fn pressure(snapshot: &Snapshot) -> Option<&Pressure> {
    snapshot.pressure.as_ref()
}

pub(crate) fn signal(snapshot: &Snapshot, key: &str) -> Option<f64> {
    pressure(snapshot)?.signal(key).map(|s| s.value)
}

/// Hours the since-startup counters cover, when that is at least an hour: a rate over less is no rate (see
/// [`counter_days_for_rate`]).
pub(crate) fn counter_hours(snapshot: &Snapshot) -> Option<f64> {
    pressure(snapshot)?.uptime_hours.filter(|h| *h >= crate::RATE_MIN_HOURS)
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

pub(crate) use culprit_check_kit::worker_queue::seen_once;

pub(crate) fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    chars.next().map(|c| c.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default()
}
