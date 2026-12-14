//! Bind the advisor to the same admitted catalog and plan handles as the missing-index check.
use super::{
    MISSING_INDEX_DECLARATION,
    candidates::{merge_candidates, request_workload},
};
use crate::analysis::indexes::{catalog, write_cost_in};
use crate::analysis::support::{since_phrase_in, writes_per_day};
use culprit_checks::views::advisor::advice_query;
use culprit_model::FindingId;
use culprit_model::engine_access::CheckPlans;
use culprit_model::reports::advice::IndexCandidate;
use culprit_mssql::optimizer_index_check::FilteredIndex;
use culprit_mssql::optimizer_index_check::advisor::{Evidence as OptimizerEvidence, Remedy};
use culprit_mssql::optimizer_index_check::assessment::{Assessment, trim_includes};
use culprit_mssql::optimizer_requests::Candidate;
use std::collections::HashSet;

pub(crate) fn candidates(
    source: crate::ResolvedSnapshot<'_>,
    plans: CheckPlans<'_>,
    findings: &HashSet<&FindingId>,
) -> Vec<IndexCandidate> {
    let candidates = merge_candidates(source.wire());
    if candidates.is_empty() {
        return Vec::new();
    }
    let snapshot = source.wire();
    let workload = request_workload(snapshot.queries(), snapshot, plans);
    candidates
        .into_iter()
        .filter_map(|candidate| {
            let linked = workload.asking(&candidate);
            bind(source, findings, candidate, &linked)
        })
        .collect()
}

fn bind(
    source: crate::ResolvedSnapshot<'_>,
    findings: &HashSet<&FindingId>,
    mut candidate: Candidate,
    linked: &[&crate::QueryStat],
) -> Option<IndexCandidate> {
    let snapshot = source.wire();
    let engine = source.access();
    let assessment = Assessment::measure(
        &candidate,
        snapshot.workload.as_ref(),
        linked,
        snapshot.pressure.as_ref().and_then(|pressure| pressure.uptime_hours),
        snapshot.tuning.as_ref(),
    );
    let table = match crate::TableStat::lookup(&snapshot.tables, &candidate.schema, &candidate.table) {
        Some(found) => snapshot.tables.get(found.position()?),
        None => None,
    };
    let filter = FilteredIndex::for_request(
        &candidate,
        snapshot.indexes.iter().map(|index| &index.base),
        table.and_then(|table| table.kind.as_deref()),
        linked,
    );
    let table_rows = table.and_then(|table| table.rows);
    if !assessment.permits_advice(table_rows, filter.as_ref()) {
        return None;
    }
    let omissions = trim_includes(
        &mut candidate,
        &snapshot.columns,
        table.and_then(|t| t.lob_bytes),
        table.and_then(|t| t.overflow_bytes),
    );
    let remedy = match filter {
        Some(filter) => {
            let remainder = filter.remainder(&candidate.include);
            let sql = filter.statement(&remainder, source.server(), source.policies())?;
            Remedy::Filtered { filter, remainder, sql }
        }
        None => {
            let fix = catalog::fix(
                snapshot,
                candidate.shape(),
                snapshot.workload.as_ref(),
                linked,
                engine,
                source.policies(),
            );
            let rebuilt = match fix.rebuilt_row {
                Some(row) => Some(&snapshot.indexes.get(row)?.base),
                None => None,
            };
            Remedy::Catalog { fix, rebuilt }
        }
    };
    let evidence = OptimizerEvidence {
        queries: linked.iter().map(|q| advice_query(snapshot.workload.as_ref(), q)).collect(),
        since: since_phrase_in(snapshot, engine),
        table_rows,
        writes_per_day: writes_per_day(snapshot, &candidate.schema, &candidate.table),
        write_cost: write_cost_in(snapshot, engine, &candidate.schema, &candidate.table),
        finding_id: FindingId::new(&MISSING_INDEX_DECLARATION.id, &candidate.subject_key())
            .ok()
            .filter(|id| findings.contains(id))
            .map(FindingId::into_string),
    };
    assessment.advice(candidate, omissions, remedy, evidence)
}
