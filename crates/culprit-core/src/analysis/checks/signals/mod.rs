//! Checks on signals beyond time and reads. Per query: runs that fail or time out, planning and JIT time, log volume,
//! lock time and result size. Per server: slow storage, connection churn, replica lag. Per object: row-lock and
//! last-page contention on indexes, constraints the optimizer can't trust, missing histograms, non-HOT updates and
//! table bloat. Pure functions of the snapshot; each says plainly what its engine measures.

pub(crate) use crate::analysis::support::{
    app_queries_in, check_monitoring_query, check_queries_touching, check_query_plan, first_verb, log_lock_waits,
    main_statement, mentions_word, names_table, predicate_columns, query_handle_of, writes_table_in,
};
#[cfg(test)]
pub(crate) use crate::analysis::support::{mssql, rate_per_day_of};
pub(crate) use crate::{EngineAccess, Finding, QueryStat, SnapshotDraft as Snapshot};
#[cfg(test)]
pub(crate) use crate::{FileIo, FileKind};
pub(crate) use culprit_model::finding::{Category, CheckInfo};
pub(crate) use culprit_model::{Severity, t};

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
pub use crate::analysis::checks::postgres::table_bloat::DEAD_EXPLAINS_BLOAT;
pub(crate) use crate::analysis::checks::postgres::table_bloat::TableBloatCheck;
pub(crate) use big_result::BigResultCheck;
pub(crate) use connection_churn::ConnectionChurnCheck;
pub(crate) use failing_query::FailingQueryCheck;
#[cfg(test)]
pub(crate) use large_rows::restate_large_rows;
pub(crate) use large_rows::{LargeRowsCheck, restate_large_rows_in};
pub(crate) use lock_time::{LockTimeCheck, lock_time_counts_the_run_in};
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

/// The metric `lock-escalations` (and `hot-rows`) report escalations under; the digest reads it back.
pub(crate) const ESCALATIONS_METRIC: &str = crate::key!("check.lock_escalations.metric.escalations");
