//! Pressure checks: memory grants, compile load, worker and connection limits, open transactions that hold cleanup
//! back, results the application reads slowly, cloud tier limits, forced checkpoints and row-lock waits. Pure functions
//! of the snapshot's waits, pressure signals and resource samples.

#[cfg(test)]
pub(crate) use crate::analysis::support::counters_may_be_reset;
pub(crate) use crate::analysis::support::{
    Handle, LargeIncludes, LockHolder, MEDIUM_MS_A_DAY, PlanStatistic, PredicateColumns, QueryImpact, SettingChange,
    amount_severity_of, app_queries_in, app_queries_with_profile, apply_query_impact, at_least_per_day_of, base_score,
    burst_hours, check_monitoring_query, check_queries_touching, check_query_plan, counted, counter_days,
    counter_days_for_rate, counter_days_since, counter_rate_per_day, counter_rate_per_day_since,
    counters_may_be_reset_in, counters_measure_a_day_in, create_filtered_index_sql_in, create_statement_index_sql_in,
    days_between, days_counted, drop_index_for_snapshot_in, drop_large_includes, drop_large_includes_in,
    find_lock_holder_in, finding, finding_with_facts, first_verb, fits_index_filter, how_many_in, index_name,
    index_work_is_material, is_monitoring_query_for_check, is_monitoring_query_in, is_monitoring_text,
    large_includes_in, log_lock_waits, log_next_waits_in, lower_set, main_statement, mentions_word, mssql, names_table,
    parse_epoch_seconds, per_day_is_measured, plan_statistics, predicate_columns, qualified_in, query_cost_context,
    query_cost_message, query_handle, query_handle_of, query_impact, query_refs, quote_in, ran_in_bursts, rate_per_day,
    rate_per_day_of, request_memory, runs_of, runs_of_all, runs_phrase, scans_sentence, scans_time_per_day,
    score_for_share, setting_change_in, severity_for_amount, severity_for_impact, severity_for_recent_time,
    severity_for_share, severity_for_share_of, severity_for_statement_share, severity_for_time, severity_for_time_of,
    since_phrase_in, source_coverage, statement_handle, statement_handle_of, statement_runs,
    statistics_maintenance_table, subject, summary_window_with, supports_online_index_in, too_rare_to_catch,
    top_findings_cost, top_findings_cost_message, top_findings_scans_message, top_findings_share, totals_basis,
    watched_days_in, window_phrase, write_target_in, write_targets_with, writes_per_day, writes_table_in,
};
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
#[cfg(test)]
pub(crate) use crate::analysis::checks::postgres::checkpoint_pressure::checkpoint_pressure;
pub use crate::analysis::checks::postgres::checkpoint_pressure::checkpoint_pressure_info;
pub(crate) use crate::analysis::checks::postgres::checkpoint_pressure::{
    CHECKPOINT_DIAGNOSIS, CheckpointPressureCheck,
};
pub(crate) use held_cleanup::HeldCleanupCheck;
pub use held_cleanup::held_cleanup_info;
pub(crate) use network_wait::NetworkWaitCheck;
pub use network_wait::network_wait_info;
pub(crate) use worker_pressure::WorkerPressureCheck;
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
