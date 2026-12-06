//! Checks of statements: the heaviest ones and why, chatty ones, plan warnings and insights, plans that changed for
//! the worse, statements that got slower, runs that swing with their values, and spills to temporary files. What several of them share (how a slow log's time is named, the
//! statement's shape) is here; each check is a file of its own.

pub(crate) use crate::analysis::indexes::scan_groups_in;
#[cfg(test)]
pub(crate) use crate::analysis::support::mssql;
pub(crate) use crate::analysis::support::{
    LockHolder, app_queries_in, burst_hours, check_query_plan, find_lock_holder_in, finding, first_verb,
    index_work_is_material, is_monitoring_query_for_check, is_monitoring_query_in, log_lock_waits, main_statement,
    names_table, parse_epoch_seconds, predicate_columns, query_handle, query_handle_of, query_impact,
    severity_for_recent_time, severity_for_time_of, since_phrase_in, statistics_maintenance_table, subject,
    write_target_in, write_targets_with,
};
pub(crate) use crate::{
    Finding, NodeKind, Plan, PlanNode, PlanVariant, PlanWarning, QueryStat, SnapshotDraft as Snapshot,
};
pub(crate) use culprit_model::finding::{Category, CheckInfo, Confidence, QueryRef, SubjectKind};
pub(crate) use culprit_model::{Capability, Fix, Metric, Severity, Unit, format, t};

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
pub use crate::analysis::checks::mssql::plan_regression::plan_regression_info;
pub(crate) use crate::analysis::checks::postgres::parallel_worker_shortfall::ParallelWorkerShortfallCheck;
pub use crate::analysis::checks::postgres::parallel_worker_shortfall::parallel_worker_shortfall_info;
pub(crate) use chatty_query::ChattyQueryCheck;
pub use chatty_query::chatty_query_info;
#[cfg(test)]
pub(crate) use heavy_query::heavy_query;
pub use heavy_query::heavy_query_info;
pub(crate) use heavy_query::{
    HeavyQueryCheck, IdleKind, StatementKind, idle_kind_in, kind_of_with_plan, late_filter_rewrite_in, slow_log_only,
    title_with_cost,
};
pub(crate) use parameter_sensitive::ParameterSensitiveCheck;
pub use parameter_sensitive::parameter_sensitive_info;
pub use plan_insights::plan_insights_info;
pub(crate) use plan_insights::{MIN_SHARE, PlanInsightsCheck, automatic_index_finding_id, plan_insights_for_queries};
pub(crate) use plan_warnings::PlanWarningsCheck;
pub use plan_warnings::plan_warnings_info;
pub use regression::{Regression, regression_info};
pub(crate) use regression::{RegressionCheck, RegressionDiagnosis, regression_timeline_in, short_when, when_phrase};
pub(crate) use temp_spill::TempSpillCheck;
pub use temp_spill::temp_spill_info;
pub(crate) use unstable_query::UnstableQueryCheck;
pub use unstable_query::unstable_query_info;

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

pub(crate) const HEAVY_SHARE: f64 = 0.05;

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

/// How one statement changes many rows by their keys (`verb` is the SQL keyword, UPDATE or DELETE), in the engine's
/// terms.
pub(crate) fn many_keys(profile: &crate::Profile, verb: &str) -> String {
    profile.many_keys_phrase(verb)
}

/// How one statement writes many rows, in the engine's terms.
pub(crate) fn bulk_insert(profile: &crate::Profile) -> String {
    profile.bulk_insert_phrase()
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

/// How a later scan shows a change to `q` on a source of running totals (pg_stat_statements, performance_schema, the
/// plan cache), with `between` what What changed should show. Those totals still hold every run from before the
/// change, so a week moves a years-long count or average by a hair: what shows it is the difference between two of
/// Culprit's scans, the first taken when the change ships (What changed snaps its periods to scans: without one then,
/// runs from before the change fall on its side). What changed carries a statement's runs, its time and its time per
/// run, never its reads or its share, so `between` names only those ([`Shows`]). Said the app's way and the CLI's. A
/// rewritten statement is a new entry there, the old one then stopped running. `None` on a windowed source (Query
/// Store, a log), whose next scan covers the runs since.
pub(crate) fn verify_between_scans(snapshot: &Snapshot, q: &QueryStat, between: &str) -> Option<String> {
    let line = what_changed_between_scans(snapshot, &t!("queries.verify.this_query"), between)?;
    Some(if crate::sql::is_session_statement(&q.text) {
        line
    } else {
        [line, t!("queries.verify.rewritten")].join(" ")
    })
}

/// [`verify_between_scans`] for a change that leaves the statements as they are (an index): `queries` names them, a
/// phrase from the catalog ("the query", "the queries listed").
pub(crate) fn what_changed_between_scans(snapshot: &Snapshot, queries: &str, between: &str) -> Option<String> {
    let source = running_totals(snapshot)?;
    Some(
        [
            t!("queries.verify.running_totals", source = source, queries = queries),
            t!("queries.verify.what_changed", command = WHAT_CHANGED_COMMAND, between = between),
        ]
        .join(" "),
    )
}

/// The source of running totals a statement's numbers are read from, where only another of Culprit's scans shows a
/// change. A number it keeps beside runs and time (temp files, rows returned, WAL, planning time) isn't in What changed,
/// so a finding says, in one sentence naming this source, to compare the two scans' totals by hand, with this scan's.
/// `None` on a windowed source (Query Store, a log), whose next scan covers the runs since.
pub(crate) fn running_totals(snapshot: &Snapshot) -> Option<String> {
    snapshot.workload.as_ref().filter(|w| !w.is_windowed()).map(|w| w.source_name())
}

/// What What changed shows of a fix to a statement, between a scan taken when it ships and a later one: only what it
/// carries (runs, time, time per run), in the direction the fix moves it ([`verify_between_scans`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Shows {
    /// A fix that cuts runs (a result cached, a call skipped or batched, a poll made rarer, a pool's reset): fewer runs
    /// and less time in all. What one run reads or takes doesn't drop, and rises where the runs left are the costly
    /// ones or a batch carries more rows.
    FewerRuns,
    /// A fix that makes each run cheaper (an index, a rewrite, a wait or a spill taken away): its time per run.
    CheaperRuns,
}

impl Shows {
    /// The clause after "there": "it should run fewer times …".
    pub(crate) fn between(self) -> String {
        match self {
            Shows::FewerRuns => t!("queries.shows.fewer_runs"),
            Shows::CheaperRuns => t!("queries.shows.cheaper_runs"),
        }
    }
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

pub(crate) use culprit_check_kit::statement_handle::capitalize;
