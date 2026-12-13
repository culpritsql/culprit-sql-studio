//! Missing-index candidate merging, existing index overlap/widening analysis, table size/history checks, and INCLUDE
//! trimming shared by the `missing-index` check and the index advisor.

use super::{QueryStat, check_query_plan, permits_table_index_advice_in};
use crate::SnapshotDraft as Snapshot;
use culprit_model::{EngineId, catalog::MissingIndex};

pub use culprit_mssql::optimizer_requests::Candidate;

#[cfg(test)]
pub(crate) fn merge_candidates(snapshot: &Snapshot) -> Vec<Candidate> {
    merge_candidates_in(snapshot, snapshot.server.engine.clone())
}

pub(crate) fn admitted_requests(snapshot: &Snapshot, engine: EngineId) -> impl Iterator<Item = &MissingIndex> {
    snapshot
        .missing_indexes
        .iter()
        .filter(move |request| permits_table_index_advice_in(snapshot, engine.clone(), &request.schema, &request.table))
}

pub(crate) fn merge_candidates_in(snapshot: &Snapshot, engine: EngineId) -> Vec<Candidate> {
    culprit_mssql::optimizer_requests::merge_candidates(admitted_requests(snapshot, engine))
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
