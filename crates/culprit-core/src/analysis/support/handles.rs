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

pub(crate) fn is_monitoring_query_for_check(q: &QueryStat, plans: CheckPlans<'_>) -> bool {
    check_monitoring_query(q, check_query_plan(q, Some(plans)))
}

pub(crate) fn check_monitoring_query(q: &QueryStat, plan: Option<PlanInput<'_>>) -> bool {
    plan.map_or_else(|| is_monitoring_text(&q.text), |plan| is_monitoring_query_in(q, plan))
}

pub fn is_monitoring_query_in(q: &QueryStat, plan: PlanInput<'_>) -> bool {
    culprit_check_kit::statement_handle::is_monitoring_query_view(q, plan.admitted_view(), is_monitoring_text)
}

// Cut 5: engine-owned catalog monitoring markers move onto each engine's Profile.
/// Statements that read the server's own catalog and statistics (monitoring tools, audits, Culprit-like agents), in
/// plain or digest form (MySQL digests quote names: `` `performance_schema` . `events_waits_current` ``).
pub fn is_monitoring_text(text: &str) -> bool {
    let t = text.to_ascii_lowercase().replace("` . `", ".").replace('`', "");
    [
        "sys.dm_",
        "sys.query_store",
        "query_store_",
        "sys.objects",
        "sys.columns",
        "information_schema.",
        "pg_catalog.",
        "pg_stat_",
        "performance_schema.",
        " mysql.",
        "(mysql.",
        " sys.",
        "(sys.",
        // SQLite's catalog, and the bookkeeping tables frameworks read on every boot or migration.
        "sqlite_master",
        "sqlite_schema",
        "sqlite_temp_master",
        "pragma_",
        "sqlite_version(",
        "__efmigrationshistory",
        "schema_migrations",
        "ar_internal_metadata",
        "django_migrations",
    ]
    .iter()
    .any(|marker| t.contains(marker))
        || t.trim_start().starts_with("pragma ")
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
    culprit_check_kit::statement_handle::indexed_app_queries(snapshot.queries(), profile, is_monitoring_text)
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
