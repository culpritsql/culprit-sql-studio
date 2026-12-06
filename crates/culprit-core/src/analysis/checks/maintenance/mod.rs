//! Maintenance checks: statistics gone stale, heaps, dead rows autovacuum hasn't reached, and transaction ID age.
//! What they share (autovacuum's thresholds for a table) is here; each check is a file of its own.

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
pub(crate) use crate::analysis::support::{counters_may_be_reset, tests};
pub(crate) use crate::{Finding, SnapshotDraft as Snapshot};
pub(crate) use culprit_model::finding::{Category, CheckInfo};
pub(crate) use culprit_model::{Capability, Severity, t};

pub(crate) mod stale_stats;
#[cfg(test)]
mod words;

pub(crate) use crate::analysis::checks::mssql::heap_table::HeapTableCheck;
pub use crate::analysis::checks::mssql::heap_table::heap_table_info;
pub(crate) use crate::analysis::checks::postgres::dead_rows::DeadRowsCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::postgres::dead_rows::dead_rows;
pub use crate::analysis::checks::postgres::dead_rows::dead_rows_info;
pub(crate) use crate::analysis::checks::postgres::xid_age::XidAgeCheck;
pub use crate::analysis::checks::postgres::xid_age::xid_age_info;
pub use stale_stats::stale_stats_info;
pub(crate) use stale_stats::{CHANGES_SINCE_UPDATE, StaleStatsCheck};

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &[
    &crate::engines::COLUMNAR_HEALTH_CHECK,
    &StaleStatsCheck,
    &HeapTableCheck,
    &DeadRowsCheck,
    &XidAgeCheck,
    &crate::analysis::checks::postgres::multixact_age::MultixactAgeCheck,
];

/// Native data horizons only. A larger catalog horizon cannot hide a smaller application-data hold.
pub(crate) fn data_cleanup_holders(snapshot: &Snapshot) -> Vec<crate::OpenTransaction> {
    snapshot
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.native.retention.as_ref())
        .filter(|retention| retention.is_valid())
        .map(|retention| {
            retention
                .oldest_observed(crate::telemetry::CleanupHorizon::Data)
                .into_iter()
                .filter(|holder| {
                    holder.transactions_behind(crate::telemetry::CleanupHorizon::Data).is_some_and(|age| age > 0)
                })
                .map(|holder| holder.display(crate::telemetry::CleanupHorizon::Data))
                .collect()
        })
        .unwrap_or_default()
}
