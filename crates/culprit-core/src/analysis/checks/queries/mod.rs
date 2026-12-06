//! Checks of statements: the heaviest ones and why, chatty ones, plan warnings and insights, plans that changed for
//! the worse, statements that got slower, runs that swing with their values, and spills to temporary files. What several of them share (how a slow log's time is named, the
//! statement's shape) is here; each check is a file of its own.

pub(crate) use crate::analysis::indexes::scan_groups_in;
#[cfg(test)]
pub(crate) use crate::analysis::support::mssql;
pub(crate) use crate::analysis::support::{
    LockHolder, app_queries_in, burst_hours, check_query_plan, find_lock_holder_in, first_verb, index_work_is_material,
    is_monitoring_query_for_check, is_monitoring_query_in, log_lock_waits, main_statement, names_table,
    parse_epoch_seconds, predicate_columns, query_handle, query_handle_of, query_impact, severity_for_recent_time,
    severity_for_time_of, since_phrase_in, statistics_maintenance_table, write_target_in, write_targets_with,
};
pub(crate) use crate::{Finding, NodeKind, Plan, PlanVariant, PlanWarning, QueryStat, SnapshotDraft as Snapshot};
#[cfg(test)]
use culprit_model::Metric;
pub(crate) use culprit_model::finding::{Category, CheckInfo};
pub(crate) use culprit_model::{Capability, t};

pub(crate) mod chatty_query;
pub(crate) mod heavy_query;
pub(crate) mod parameter_sensitive;
pub(crate) mod plan_insights;
pub(crate) mod plan_warnings;
pub(crate) mod recorded_waits;
mod regression;
pub(crate) mod repeated_request;
pub(crate) mod temp_spill;
pub(crate) mod unstable_query;
#[cfg(test)]
mod words;

pub(crate) use crate::analysis::checks::mssql::plan_regression::PlanRegressionCheck;
pub(crate) use crate::analysis::checks::postgres::parallel_worker_shortfall::ParallelWorkerShortfallCheck;
pub(crate) use chatty_query::ChattyQueryCheck;
#[cfg(test)]
pub(crate) use heavy_query::heavy_query;
pub(crate) use heavy_query::{
    HeavyQueryCheck, IdleKind, StatementKind, idle_kind_in, kind_of_with_plan, late_filter_rewrite_in, slow_log_only,
    title_with_cost,
};
pub(crate) use parameter_sensitive::ParameterSensitiveCheck;
pub(crate) use plan_insights::{MIN_SHARE, PlanInsightsCheck, automatic_index_finding_id, plan_insights_for_queries};
pub(crate) use plan_warnings::PlanWarningsCheck;
pub(crate) use regression::{RegressionCheck, RegressionDiagnosis, regression_timeline_in, short_when, when_phrase};
pub(crate) use temp_spill::TempSpillCheck;
pub(crate) use unstable_query::UnstableQueryCheck;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &[
    &crate::engines::sqlite::LOGGED_ERRORS_CHECK,
    &repeated_request::RepeatedRequestCheck,
    &HeavyQueryCheck,
    &crate::analysis::checks::yugabyte::internal_retries::InternalRetriesCheck,
    &ChattyQueryCheck,
    &PlanWarningsCheck,
    &PlanInsightsCheck,
    &PlanRegressionCheck,
    &RegressionCheck,
    &UnstableQueryCheck,
    &ParameterSensitiveCheck,
    &ParallelWorkerShortfallCheck,
    &TempSpillCheck,
];

/// The share of database time a statement is weighed by for being heavy, the one every surface states
/// ([`culprit_core::Workload::statement_share`]): over Culprit's scans where they measured it, higher or lower than its
/// share of the source's totals, otherwise its share of the workload.
pub(crate) fn heavy_share(snapshot: &Snapshot, q: &QueryStat) -> f64 {
    snapshot.workload.as_ref().map_or(0.0, |w| w.statement_share(q))
}

/// A statement's average run as a metric, named for what it is over: over Culprit's scans where they measured it, with
/// the totals' beside it where the two differ twofold (never for a recent entry, whose totals are those runs diluted);
/// otherwise its average. Every check that shows a statement's average beside its share says it this way.
#[cfg(test)]
pub(crate) fn average_metrics(snapshot: &Snapshot, q: &QueryStat) -> Vec<Metric> {
    culprit_checks::heavy_query::average_metrics(snapshot.workload.as_ref(), q)
}

/// The columns an INSERT's column list names, unquoted: `INSERT INTO t (a, "b") VALUES …` is `a, b`. `None` without
/// one (`INSERT INTO t VALUES …`): it sets every column.
pub(crate) fn insert_columns(text: &str) -> Option<Vec<String>> {
    let (at, verb) = first_verb(text)?;
    let rest = text[at + verb.len()..].trim_start();
    let open = rest.find('(')?;
    // Only the target before the list: a VALUES, SELECT or OUTPUT first means there is none.
    if rest[..open]
        .split_whitespace()
        .any(|w| ["values", "select", "default", "output"].iter().any(|k| w.eq_ignore_ascii_case(k)))
    {
        return None;
    }
    let close = open + rest[open..].find(')')?;
    let columns: Vec<String> = rest[open + 1..close]
        .split(',')
        .map(|c| c.trim().trim_matches(|ch| matches!(ch, '"' | '`' | '[' | ']')).to_string())
        .filter(|c| !c.is_empty())
        .collect();
    (verb == "insert" && !columns.is_empty()).then_some(columns)
}

/// Whether an INSERT sets every column of a unique key of `table` (a key the database generates, an identity or a
/// sequence, never repeats): another transaction can insert the same key, and waits for this one to commit. Unknown,
/// with no index listed for the table, is true.
pub(crate) fn inserts_repeatable_key(snapshot: &Snapshot, q: &QueryStat, table: &crate::TableStat) -> bool {
    snapshot.indexes_on(&table.schema, &table.name).next().is_none()
        || inserted_unique_key(snapshot, q, table).is_some()
}

/// The unique index of `table` (the primary key first) whose every column an INSERT's column list sets, or every one
/// when it has no list: each run looks its key up there before it writes, and another transaction can insert the same
/// key. `None` when no enabled unique index has all its columns set by it.
pub(crate) fn inserted_unique_key<'a>(
    snapshot: &'a Snapshot,
    q: &QueryStat,
    table: &'a crate::TableStat,
) -> Option<&'a crate::IndexStat> {
    let columns = insert_columns(main_statement(&q.text));
    snapshot
        .indexes_on(&table.schema, &table.name)
        .filter(|i| (i.is_unique || i.is_primary_key) && !i.is_disabled)
        .filter(|i| match &columns {
            // An expression (lower(email)) is of columns the list may name: it can repeat.
            Some(named) => i.columns.iter().all(|c| {
                !c.chars().all(|ch| ch.is_alphanumeric() || ch == '_')
                    || named.iter().any(|n| n.eq_ignore_ascii_case(c))
            }),
            None => true,
        })
        .min_by_key(|i| !i.is_primary_key)
}

/// What changed from the command line, the way a finding says it: findings are shared and exported without their
/// connection's name, so it is a placeholder there (the agent brief, read where Culprit runs, names the connection).
pub use culprit_checks::indexes::wording::WHAT_CHANGED_COMMAND;

/// Text lowercased with names unquoted, whitespace collapsed and no space before an opening parenthesis, so `COUNT ( * )`
/// (MySQL's digest text) and `[dbo].[f] (x)` read like `count(*)` and `dbo.f(x)`.
pub(crate) use culprit_checks::heavy_query::squeeze;

/// What a workload's times add up to, in sentences: "database time", or "logged slow-run time" when the slow query log
/// keeps only runs over long_query_time.
pub(crate) fn time_noun(snapshot: &Snapshot) -> String {
    t!("queries.time_noun", of = if slow_log_only(snapshot) { "slow_log" } else { "database" })
}
