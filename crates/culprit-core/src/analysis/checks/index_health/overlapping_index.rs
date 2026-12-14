use super::{CheckInfo, Finding, IndexStat};
use crate::analysis::checks::context::CheckContext;
use crate::analysis::checks::indexes::diagnosis::{catalog_check, index_subject_key};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_checks::indexes::CatalogRule;
use culprit_model::t;

pub fn overlapping_index_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_checks::indexes::overlap::DECLARATION.info(
        engines.roster().engines(),
        t!("check.overlapping_index.info.title"),
        t!("check.overlapping_index.info.description"),
    )
}

check!(
    OverlappingIndexCheck: overlapping_index_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::IndexHistory],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    catalog_check(context, CatalogRule::Overlapping)
}

pub(crate) fn overlapping_index_finding_id(index: &IndexStat) -> Option<culprit_model::FindingId> {
    culprit_model::FindingId::new(&culprit_checks::indexes::overlap::DECLARATION.id, &index_subject_key(index)).ok()
}
