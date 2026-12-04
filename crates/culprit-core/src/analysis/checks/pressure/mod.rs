//! Pressure checks: memory grants, compile load, worker and connection limits, open transactions that hold cleanup
//! back, results the application reads slowly, cloud tier limits, forced checkpoints and row-lock waits. Pure functions
//! of the snapshot's waits, pressure signals and resource samples.

pub(crate) use crate::analysis::support::*;
pub(crate) use crate::waits::category_key;
pub(crate) use crate::{
    Check, CleanupHolder, EngineAccess, Finding, Pressure, QueryStat, SignalStatus, SignalUnit,
    SnapshotDraft as Snapshot, TransactionActivity,
};
pub(crate) use culprit_model::finding::{Category, CheckInfo, Confidence, SubjectKind};
pub(crate) use culprit_model::{Fix, Metric, Severity, Unit, format, key, t};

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
pub(crate) const CHECKS: &[&dyn Check] = &[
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

/// A single sighting at the moment of the scan, with nothing on record: worth watching, not acting on.
pub(crate) fn seen_once() -> String {
    t!(
        "common.caveat.seen_once",
        waits = crate::t!("core.dashboard.tile.waits"),
        now = crate::t!("core.dashboard.tile.now")
    )
}

/// How long the counters kept since the server started have counted, as a sentence says it mid-way: "since SQL Server
/// started 3 days ago".
pub(crate) fn uptime_phrase(snapshot: &Snapshot, access: EngineAccess) -> String {
    uptime(snapshot, access, false)
}

/// [`uptime_phrase`] opening a sentence: "Since SQL Server started 3 days ago".
pub(crate) fn uptime_opening(snapshot: &Snapshot, access: EngineAccess) -> String {
    uptime(snapshot, access, true)
}

fn uptime(snapshot: &Snapshot, access: EngineAccess, opening: bool) -> String {
    uptime_words(
        pressure(snapshot).and_then(|pressure| pressure.uptime_hours),
        crate::analysis::signals::engine_name(snapshot, access),
        opening,
    )
}

fn uptime_words(hours: Option<f64>, engine: &str, opening: bool) -> String {
    match (hours, opening) {
        (Some(h), opening) if h >= 47.0 => {
            let n = (h / 24.0).round();
            if opening {
                t!("common.since_started.days_opening", engine = engine, n = n, days = format!("{n}"))
            } else {
                t!("common.since_started.days", engine = engine, n = n, days = format!("{n}"))
            }
        }
        (Some(h), opening) if h >= 1.5 => {
            let n = h.round();
            if opening {
                t!("common.since_started.hours_opening", engine = engine, n = n, hours = format!("{n}"))
            } else {
                t!("common.since_started.hours", engine = engine, n = n, hours = format!("{n}"))
            }
        }
        (Some(h), opening) => {
            let n = (h * 60.0).round().max(1.0);
            if opening {
                t!("common.since_started.minutes_opening", engine = engine, n = n, minutes = format!("{n}"))
            } else {
                t!("common.since_started.minutes", engine = engine, n = n, minutes = format!("{n}"))
            }
        }
        (None, false) => t!("common.since_started.unknown", engine = engine),
        (None, true) => t!("common.since_started.unknown_opening", engine = engine),
    }
}

pub(crate) fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    chars.next().map(|c| c.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default()
}

/// Server-level findings key on `server`, never the connection's name: finding ids travel into exports, PR comments
/// and agent briefs, which must not name the connection. They only need to be stable within one connection's reports.
pub(crate) fn server_key(_: &Snapshot) -> String {
    "server".to_string()
}

/// A PostgreSQL size setting ("1GB", "512MB", "64kB", or a bare number of MB as `max_wal_size` reports it) in MB.
pub(crate) fn size_in_mb(text: &str) -> Option<f64> {
    let text = text.trim();
    let digits = text.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(text.len());
    let number: f64 = text[..digits].parse().ok()?;
    let factor = match text[digits..].trim().to_ascii_lowercase().as_str() {
        "" | "mb" => 1.0,
        "kb" => 1.0 / 1024.0,
        "gb" => 1024.0,
        "tb" => 1024.0 * 1024.0,
        _ => return None,
    };
    Some(number * factor)
}
