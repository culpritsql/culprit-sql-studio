use super::{CheckInfo, Finding};
use crate::analysis::checks::context::CheckContext;
use crate::analysis::checks::indexes::diagnosis::catalog_check;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_checks::indexes::CatalogRule;

pub fn overlapping_index_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_checks::indexes::overlap::DECLARATION.info(engines.roster().engines())
}

check!(
    OverlappingIndexCheck: overlapping_index_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::IndexHistory],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    catalog_check(context, CatalogRule::Overlapping)
}
