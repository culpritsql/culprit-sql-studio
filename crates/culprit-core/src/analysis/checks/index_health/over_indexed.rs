//! Bind the portable write-upkeep diagnosis to the registered check slot.

use super::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::checks::indexes::diagnosis::catalog_check;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_checks::indexes::CatalogRule;

check!(
    OverIndexedCheck: culprit_checks::indexes::overindexed::DECLARATION,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::Tables(culprit_check_kit::evidence::requirements::TableMeasure::Writes)],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    catalog_check(context, CatalogRule::OverIndexed)
}
