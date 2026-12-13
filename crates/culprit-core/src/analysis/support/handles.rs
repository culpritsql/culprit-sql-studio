use crate::analysis::plan_presentation::PlanInput;
use crate::{QueryStat, SnapshotDraft as Snapshot};
use culprit_model::dialect::grammar::GrammarProfile;
use culprit_model::engine_access::CheckPlans;

use culprit_check_kit::statement_handle::{Handle, TableAccess, TableTarget};

pub(crate) fn table_target(snapshot: &Snapshot, schema: &str, table: &str) -> TableTarget {
    let mut candidates = snapshot.tables.iter().filter(|row| row.name.eq_ignore_ascii_case(table));
    let unambiguous =
        candidates.next().is_some_and(|row| row.schema.eq_ignore_ascii_case(schema)) && candidates.next().is_none();
    TableTarget::new(&snapshot.server.database, schema, table, unambiguous)
}

/// A table match keeps its position in the original workload even when earlier queries were filtered.
pub(crate) struct TableQuery<'a> {
    pub position: usize,
    pub query: &'a QueryStat,
    pub plan: Option<PlanInput<'a>>,
    pub access: TableAccess,
}

/// Like the saved table relation lookup, with excluded plans following its text branch.
pub(crate) fn check_queries_touching<'a, 'g, 'p>(
    snapshot: &'a Snapshot,
    schema: &str,
    table: &str,
    grammar: &'g GrammarProfile,
    plans: Option<CheckPlans<'p>>,
) -> impl Iterator<Item = TableQuery<'a>> + use<'a, 'g, 'p> {
    let target = table_target(snapshot, schema, table);
    snapshot.queries().iter().enumerate().filter_map(move |(position, query)| {
        let plan = check_query_plan(query, plans);
        let access = target.access(&query.text, plan.map(|plan| plan.wire().portable()), grammar)?;
        Some(TableQuery { position, query, plan, access })
    })
}

/// A preparation step can replace a plan after pipeline admission, and a public check can be
/// called directly. In either case a plan refused by the roster cannot provide query evidence.
pub(crate) fn check_query_plan<'a>(q: &'a QueryStat, plans: Option<CheckPlans<'_>>) -> Option<PlanInput<'a>> {
    culprit_check_kit::statement_handle::check_query_plan_view(q, plans).map(PlanInput::from_view)
}

pub(crate) fn is_monitoring_query_for_check(
    q: &QueryStat,
    plans: CheckPlans<'_>,
    owner: &culprit_model::Profile,
) -> bool {
    check_monitoring_query(q, check_query_plan(q, Some(plans)), owner)
}

pub(crate) fn check_monitoring_query(
    q: &QueryStat,
    plan: Option<PlanInput<'_>>,
    owner: &culprit_model::Profile,
) -> bool {
    plan.map_or_else(|| owner.is_monitoring_text(&q.text), |plan| is_monitoring_query_in(q, plan))
}

pub fn is_monitoring_query_in(q: &QueryStat, plan: PlanInput<'_>) -> bool {
    plan.policy().is_monitoring_text(&q.text)
}

/// The application's queries in the snapshot, without monitoring and catalog statements.
pub fn app_queries_in(
    snapshot: &Snapshot,
    engine: culprit_model::engine_access::EngineAccess,
) -> impl Iterator<Item = &QueryStat> {
    app_queries_with_profile(snapshot, engine.profile())
}

pub(crate) fn app_queries_with_profile<'a>(
    snapshot: &'a Snapshot,
    profile: &culprit_model::Profile,
) -> impl Iterator<Item = &'a QueryStat> {
    indexed_app_queries(snapshot, profile).map(|(_, query)| query)
}

pub(crate) fn indexed_app_queries<'a>(
    snapshot: &'a Snapshot,
    profile: &culprit_model::Profile,
) -> impl Iterator<Item = (usize, &'a QueryStat)> {
    culprit_check_kit::statement_handle::indexed_app_queries(snapshot.queries(), profile)
}

/// "a read from Orders", "an UPDATE of Users" — a short handle for a query in titles.
pub fn query_handle(q: &QueryStat) -> String {
    query_handle_of(q).words()
}

/// What [`query_handle`] names statement `q` by.
pub fn query_handle_of<P, C, V, W>(q: &culprit_model::workload::QueryStat<P, C, V, W>) -> Handle {
    culprit_check_kit::statement_handle::query_handle_of_with(q, culprit_mssql::statistics_maintenance_table)
}

/// `query_handle` for bare statement text.
pub fn statement_handle(text: &str) -> String {
    statement_handle_of(text).words()
}

/// What [`statement_handle`] names a statement by.
pub fn statement_handle_of(text: &str) -> Handle {
    culprit_check_kit::statement_handle::statement_handle_of_with(text, culprit_mssql::statistics_maintenance_table)
}
