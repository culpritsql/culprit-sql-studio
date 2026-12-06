use crate::analysis::plan_presentation::PlanInput;
use crate::dialect::GrammarProfile;
use crate::{CheckPlans, QueryStat, SnapshotDraft as Snapshot};
pub use culprit_model::sql::main_statement;

// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_check_kit::statement_handle::{
    Handle, first_verb, is_monitoring_text, mentions_word, names_table, write_target_in, write_targets_with,
    writes_table_in,
};

/// Like the saved table relation lookup, with excluded plans following its text branch.
pub(crate) fn check_queries_touching<'a, 'g, 'p>(
    snapshot: &'a Snapshot,
    schema: &str,
    table: &str,
    grammar: &'g GrammarProfile,
    plans: Option<CheckPlans<'p>>,
) -> impl Iterator<Item = (&'a QueryStat, Option<PlanInput<'a>>)> + use<'a, 'g, 'p> {
    let qualified = format!("{schema}.{table}").to_ascii_lowercase();
    let table = table.to_ascii_lowercase();
    snapshot.queries().iter().filter_map(move |q| {
        let plan = check_query_plan(q, plans);
        culprit_check_kit::statement_handle::touches_table(q, plan.map(PlanInput::wire), &qualified, &table, grammar)
            .then_some((q, plan))
    })
}

/// A preparation step can replace a plan after pipeline admission, and a public check can be
/// called directly. In either case a plan refused by the roster cannot provide query evidence.
pub(crate) fn check_query_plan<'a>(q: &'a QueryStat, plans: Option<CheckPlans<'_>>) -> Option<PlanInput<'a>> {
    culprit_check_kit::statement_handle::check_query_plan_view(q, plans).map(PlanInput::from_view)
}

pub(crate) fn is_monitoring_query_for_check(q: &QueryStat, plans: CheckPlans<'_>) -> bool {
    check_monitoring_query(q, check_query_plan(q, Some(plans)))
}

pub(crate) fn check_monitoring_query(q: &QueryStat, plan: Option<PlanInput<'_>>) -> bool {
    plan.map_or_else(|| is_monitoring_text(&q.text), |plan| is_monitoring_query_in(q, plan))
}

pub fn is_monitoring_query_in(q: &QueryStat, plan: PlanInput<'_>) -> bool {
    culprit_check_kit::statement_handle::is_monitoring_query_view(q, plan.admitted_view())
}

/// The application's queries in the snapshot, without monitoring and catalog statements.
pub fn app_queries_in(snapshot: &Snapshot, engine: crate::EngineAccess) -> impl Iterator<Item = &QueryStat> {
    app_queries_with_profile(snapshot, engine.profile())
}

pub(crate) fn app_queries_with_profile<'a>(
    snapshot: &'a Snapshot,
    profile: &crate::Profile,
) -> impl Iterator<Item = &'a QueryStat> {
    culprit_check_kit::statement_handle::app_queries_with_profile(snapshot.queries(), profile)
}

/// "a read from Orders", "an UPDATE of Users" — a short handle for a query in titles.
pub fn query_handle(q: &QueryStat) -> String {
    query_handle_of(q).words()
}

/// What [`query_handle`] names statement `q` by.
pub fn query_handle_of<P, C, V, W, T>(q: &culprit_model::workload::QueryStat<P, C, V, W, T>) -> Handle {
    // Cut 5: statistics_maintenance_table moves to culprit-mssql.
    culprit_check_kit::statement_handle::query_handle_of_with(q, statistics_maintenance_table)
}

/// `query_handle` for bare statement text.
pub fn statement_handle(text: &str) -> String {
    statement_handle_of(text).words()
}

/// What [`statement_handle`] names a statement by.
pub fn statement_handle_of(text: &str) -> Handle {
    // Cut 5: statistics_maintenance_table moves to culprit-mssql.
    culprit_check_kit::statement_handle::statement_handle_of_with(text, statistics_maintenance_table)
}

// Cut 5: moves to culprit-mssql.
/// UPDATE STATISTICS is optimizer maintenance, not an UPDATE of application rows.
pub(crate) fn statistics_maintenance_table(text: &str) -> Option<String> {
    crate::sql::mssql_statistics_target(text)
}
