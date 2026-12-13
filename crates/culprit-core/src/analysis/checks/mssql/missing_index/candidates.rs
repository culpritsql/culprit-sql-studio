//! Project current SQL Server catalog parents and admitted statement plans into the optimizer's checks.
use super::{QueryStat, check_query_plan};
use crate::SnapshotDraft as Snapshot;
use culprit_model::catalog::MissingIndex;
use culprit_mssql::optimizer_requests::Candidate;

pub(crate) fn permits_table_advice(snapshot: &Snapshot, schema: &str, name: &str) -> bool {
    culprit_mssql::optimizer_requests::permits_table_advice(
        &snapshot.sources,
        crate::facts::mssql::indexed_views(snapshot),
        snapshot.tables.iter().map(|table| (table.schema.as_str(), table.name.as_str())),
        schema,
        name,
    )
}

pub(super) fn admitted_requests(snapshot: &Snapshot) -> impl Iterator<Item = &MissingIndex> {
    snapshot
        .missing_indexes
        .iter()
        .filter(move |request| permits_table_advice(snapshot, &request.schema, &request.table))
}

pub(crate) fn merge_candidates(snapshot: &Snapshot) -> Vec<Candidate> {
    culprit_mssql::optimizer_requests::merge_candidates(admitted_requests(snapshot))
}

/// Link only plans admitted at the same boundary as the rest of the check.
pub(crate) fn asking_queries<'a>(
    queries: &'a [QueryStat],
    candidate: &Candidate,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Vec<&'a QueryStat> {
    candidate.linked_queries(
        queries,
        |query| &query.id,
        |query| query.query_hash.as_deref(),
        |query| Some(check_query_plan(query, plans)?.wire().index_hints.as_slice()),
    )
}
