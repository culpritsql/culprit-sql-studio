use super::{Capability, Category, CheckInfo, Finding, IndexStat};
use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::indexes::diagnosis::{catalog_check, index_subject_key};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_checks::indexes::CatalogRule;
use culprit_model::t;

const ID: &str = "overlapping-index";

pub(crate) fn overlapping_index_declaration() -> culprit_check_kit::CheckDecl {
    CatalogRule::Overlapping.declaration(culprit_model::CheckId::parse(ID).expect("declared check ID"))
}

pub fn overlapping_index_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    let declaration = overlapping_index_declaration();
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.overlapping_index.info.title"),
        category: Category::Indexes,
        engines: roster.engines().filter(|owner| declaration.applies(*owner)).map(|owner| owner.id()).collect(),
        requires: vec![Capability::IndexUsage],
        description: t!("check.overlapping_index.info.description"),
    }
}

check!(
    OverlappingIndexCheck: overlapping_index_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::IndexHistory],
);

fn run(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
) -> culprit_model::error::Result<Vec<Finding>> {
    catalog_check(source, scan, CatalogRule::Overlapping, overlapping_index_declaration())
}

pub(crate) fn overlapping_index_finding_id(index: &IndexStat) -> Option<culprit_model::FindingId> {
    culprit_model::FindingId::new(&overlapping_index_declaration().id, &index_subject_key(index)).ok()
}

pub(crate) fn overlapping_pairs_in(
    snapshot: &Snapshot,
    access: culprit_model::engine_access::EngineAccess,
) -> Vec<(&IndexStat, &IndexStat)> {
    use crate::analysis::checks::indexes::diagnosis::{search_rows, usage};
    let rows = search_rows(snapshot);
    let usage = usage(snapshot, access.profile());
    let redundant = culprit_checks::indexes::catalog::redundant(
        &rows,
        usage,
        &snapshot.taken_at,
        access.profile().supports_vacuum_and_not_valid_constraints(),
    );
    culprit_checks::indexes::catalog::overlapping(&rows, usage, &snapshot.taken_at, &redundant)
        .into_iter()
        .map(|(a, b)| (&snapshot.indexes[a], &snapshot.indexes[b]))
        .collect()
}
