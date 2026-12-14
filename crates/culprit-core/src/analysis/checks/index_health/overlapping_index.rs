use super::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::checks::indexes::diagnosis::catalog_check;
use culprit_checks::indexes::CatalogRule;

check!(OverlappingIndexCheck: culprit_checks::indexes::overlap::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    catalog_check(context, CatalogRule::Overlapping)
}
