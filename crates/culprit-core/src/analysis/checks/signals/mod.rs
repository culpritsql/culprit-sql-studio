//! Checks on signals beyond time and reads. Per query: runs that fail or time out, planning and JIT time, log volume,
//! lock time and result size. Per server: slow storage, connection churn, replica lag. Per object: row-lock and
//! last-page contention on indexes, constraints the optimizer can't trust, missing histograms, non-HOT updates and
//! table bloat. Pure functions of the snapshot; each says plainly what its engine measures.

pub(crate) use std::collections::BTreeMap;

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
pub(crate) use crate::{EngineAccess, Finding, IndexStat, QueryStat, SnapshotDraft as Snapshot, TableStat};
#[cfg(test)]
pub(crate) use crate::{FileIo, FileKind};
pub(crate) use culprit_model::finding::{Category, CheckInfo, Confidence, QueryRef, SubjectKind};
pub(crate) use culprit_model::{Fix, Metric, Severity, Unit, format, key, t};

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
pub use crate::analysis::checks::mssql::hot_rows::hot_rows_info;
pub(crate) use crate::analysis::checks::mssql::last_page_insert::LastPageInsertCheck;
pub use crate::analysis::checks::mssql::last_page_insert::last_page_insert_info;
pub(crate) use crate::analysis::checks::mssql::lock_escalations::LockEscalationsCheck;
pub use crate::analysis::checks::mssql::lock_escalations::lock_escalations_info;
pub(crate) use crate::analysis::checks::mysql::missing_histogram::MissingHistogramCheck;
pub use crate::analysis::checks::mysql::missing_histogram::missing_histogram_info;
pub(crate) use crate::analysis::checks::postgres::hot_updates::HotUpdatesCheck;
pub use crate::analysis::checks::postgres::hot_updates::hot_updates_info;
pub(crate) use crate::analysis::checks::postgres::jit_overhead::JitOverheadCheck;
pub use crate::analysis::checks::postgres::jit_overhead::jit_overhead_info;
pub use crate::analysis::checks::postgres::table_bloat::{DEAD_EXPLAINS_BLOAT, table_bloat_info};
pub(crate) use crate::analysis::checks::postgres::table_bloat::{ID, TableBloatCheck};
pub(crate) use big_result::BigResultCheck;
pub use big_result::big_result_info;
pub(crate) use connection_churn::ConnectionChurnCheck;
pub use connection_churn::connection_churn_info;
pub(crate) use failing_query::FailingQueryCheck;
pub use failing_query::failing_query_info;
pub use large_rows::large_rows_info;
#[cfg(test)]
pub(crate) use large_rows::restate_large_rows;
pub(crate) use large_rows::{LargeRowsCheck, restate_large_rows_in};
pub use lock_time::lock_time_info;
pub(crate) use lock_time::{LockTimeCheck, lock_time_counts_the_run_in};
pub(crate) use log_volume::LogVolumeCheck;
pub use log_volume::log_volume_info;
pub use planning_time::planning_time_info;
pub(crate) use planning_time::{PlanningTimeCheck, comparable_planning_time};
pub(crate) use replica_lag::ReplicaLagCheck;
pub use replica_lag::replica_lag_info;
pub(crate) use slow_storage::SlowStorageCheck;
pub use slow_storage::slow_storage_info;
pub(crate) use untrusted_constraint::UntrustedConstraintCheck;
pub use untrusted_constraint::untrusted_constraint_info;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) use culprit_check_kit::workload_finding::share_words;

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

/// The statement's verb, a `WITH` list resolved to the statement it leads to.
pub(crate) fn verb(text: &str) -> String {
    main_statement(text).split(|c: char| !c.is_ascii_alphabetic()).next().unwrap_or("").to_ascii_lowercase()
}

pub(crate) fn is_read(q: &QueryStat) -> bool {
    matches!(verb(&q.text).as_str(), "select" | "with" | "values" | "table")
}

/// A read whose rows go to the client. `SELECT … INTO #t` (or a new table), `SELECT … INTO OUTFILE` and `SELECT @v = …`
/// / `SELECT @v := …` start with SELECT but keep their rows on the server.
pub(crate) fn returns_rows(q: &QueryStat) -> bool {
    if !is_read(q) {
        return false;
    }
    let lower = q.text.to_ascii_lowercase().replace(['\n', '\r', '\t'], " ");
    let words: Vec<&str> = lower.split_whitespace().collect();
    // `INTO` before the first FROM, outside parentheses and strings, is SELECT INTO; MySQL also writes it last.
    let mut depth = 0i32;
    for w in &words {
        depth += w.matches('(').count() as i32 - w.matches(')').count() as i32;
        if depth > 0 {
            continue;
        }
        match *w {
            "from" => break,
            "into" => return false,
            _ => {}
        }
    }
    if lower.contains(" into outfile") || lower.contains(" into dumpfile") || lower.contains(" into @") {
        return false;
    }
    // The first item of the select list assigns a variable: `SELECT @total = SUM(x)` (SQL Server), `@v := …` (MySQL).
    let mut list = words.iter().skip(1).skip_while(|w| matches!(**w, "distinct" | "all" | "top")).peekable();
    if let Some(first) = list.next() {
        let first = if first.starts_with('(') || first.chars().all(|c| c.is_ascii_digit()) {
            list.next().copied().unwrap_or(first)
        } else {
            first
        };
        if first.starts_with('@') && !first.starts_with("@@") {
            let rest = &lower[lower.find(first).unwrap_or(0) + first.len()..];
            let assigns = first.contains(":=")
                || first.ends_with('=')
                || rest.trim_start().starts_with('=')
                || rest.trim_start().starts_with(":=");
            if assigns {
                return false;
            }
        }
    }
    true
}

pub(crate) fn is_write(q: &QueryStat) -> bool {
    matches!(verb(&q.text).as_str(), "insert" | "update" | "delete" | "merge" | "copy" | "replace" | "upsert")
}

pub(crate) fn lock_ms(q: &QueryStat) -> f64 {
    q.observed_wait_ms(crate::telemetry::WaitClass::Lock).unwrap_or(0.0)
}

pub(crate) use culprit_check_kit::workload_finding::total_wait;

pub(crate) fn severity_score(f: &mut Finding) {
    f.impact.score = f.impact.score.max(base_score(f.severity));
}

pub(crate) fn per_run(total: f64, runs: f64) -> f64 {
    culprit_check_kit::query_health::per_execution(total, runs)
}

/// Whether the workload window's start is only a lower bound: pg_stat_statements before PostgreSQL 14 keeps no reset
/// time, so the window is dated from the server's start, but the counts survive a clean restart and may be far older.
pub(crate) fn window_start_unknown(snapshot: &Snapshot, profile: &crate::Profile) -> bool {
    profile.workload_window_start_is_exact_reset()
        && !crate::version_at_least(&snapshot.server.version, [14, 0, 0])
        && snapshot.workload.as_ref().is_some_and(|w| !w.is_windowed())
}

/// The grade of a count kept since the server started (or its statistics were reset), the one way every check here
/// grades one: such a count keeps no time for each event, so a burst months ago reads the same as one this morning.
/// It escalates only on a daily rate measured over an hour or more of counters ([`counter_rate_per_day`]) reaching
/// `high` or `medium`; without one it is history, Low.
pub(crate) fn since_start_severity(rate_per_day: Option<f64>, high: f64, medium: f64) -> Severity {
    culprit_check_kit::query_health::since_start_severity(rate_per_day, high, medium)
}

pub(crate) const GB: f64 = 1024.0 * 1024.0 * 1024.0;
pub(crate) const MB: f64 = 1024.0 * 1024.0;

pub(crate) fn index_label(i: &IndexStat) -> String {
    format!("{}.{}", i.schema, i.table)
}

/// The metric `lock-escalations` (and `hot-rows`) report escalations under; the digest reads it back.
pub(crate) const ESCALATIONS_METRIC: &str = crate::key!("check.lock_escalations.metric.escalations");
