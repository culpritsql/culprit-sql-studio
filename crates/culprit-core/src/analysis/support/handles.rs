use crate::analysis::plan_presentation::PlanInput;
use crate::{QueryStat, SnapshotDraft as Snapshot};
use culprit_model::engine_access::CheckPlans;

use culprit_check_kit::statement_handle::TableTarget;

pub(crate) fn table_target(snapshot: &Snapshot, schema: &str, table: &str) -> TableTarget {
    TableTarget::from_catalog(
        &snapshot.server.database,
        schema,
        table,
        snapshot.tables.iter().map(|row| (row.schema.as_str(), row.name.as_str())),
    )
}

/// A preparation step can replace a plan after pipeline admission, and a public check can be
/// called directly. In either case a plan refused by the roster cannot provide query evidence.
pub(crate) fn check_query_plan<'a>(q: &'a QueryStat, plans: Option<CheckPlans<'_>>) -> Option<PlanInput<'a>> {
    culprit_check_kit::statement_handle::check_query_plan_view(q, plans).map(PlanInput::from_view)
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
