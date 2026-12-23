//! Bind the advisor to the same admitted catalog and plan handles as the missing-index check.
use super::candidates::{merge_candidates, request_workload};
use crate::analysis::indexes::{IndexCatalogRows, diagnosis};
use culprit_check_kit::index_findings::links::CatalogLinks;
use culprit_model::engine_access::CheckPlans;
use culprit_model::reports::advice::IndexCandidate;
use culprit_mssql::optimizer_index_check::advisor::Advisor;

pub(crate) fn candidates(
    source: crate::ResolvedSnapshot<'_>,
    plans: CheckPlans<'_>,
    findings: &CatalogLinks<'_>,
) -> Vec<IndexCandidate> {
    let candidates = merge_candidates(source.wire());
    if candidates.is_empty() {
        return Vec::new();
    }
    let snapshot = source.wire();
    let workload = request_workload(snapshot.queries(), snapshot, plans);
    let catalog = IndexCatalogRows::from_snapshot(snapshot);
    let access = source.access();
    let advisor = Advisor {
        server: source.server(),
        policies: source.policies(),
        workload: snapshot.workload.as_ref(),
        uptime_hours: snapshot.pressure.as_ref().and_then(|pressure| pressure.uptime_hours),
        tuning: snapshot.mssql().and_then(|facts| facts.tuning.as_ref()),
        columns: &snapshot.columns,
        reading: diagnosis::counter_reading(snapshot, access),
        covers_week: diagnosis::usage(snapshot, access.profile()).covers_week(),
        findings,
    };
    candidates
        .into_iter()
        .filter_map(|candidate| {
            let table = snapshot.table(&candidate.schema, &candidate.table)?;
            let linked = workload.asking(&candidate);
            advisor.candidate(
                candidate,
                &linked,
                &table.base,
                snapshot.indexes.iter().map(|index| &index.base),
                |shape, writes| {
                    culprit_checks::indexes::remedy::choose(
                        &catalog,
                        source.server(),
                        source.policies(),
                        shape,
                        &linked,
                        || Some((catalog.target(shape.schema, shape.table), writes)),
                    )
                },
            )
        })
        .collect()
}
