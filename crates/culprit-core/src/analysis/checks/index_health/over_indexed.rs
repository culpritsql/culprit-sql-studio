//! Bind the portable write-upkeep diagnosis to the registered check slot.
use super::{Capability, Category, CheckInfo, Finding};
use crate::analysis::checks::indexes::diagnosis::catalog_check;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_checks::indexes::CatalogRule;
use culprit_model::t;

const ID: &str = "over-indexed";

pub(crate) fn over_indexed_declaration() -> culprit_check_kit::CheckDecl {
    CatalogRule::OverIndexed.declaration(culprit_model::CheckId::parse(ID).expect("declared check ID"))
}

pub fn over_indexed_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    let declaration = over_indexed_declaration();
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.over_indexed.info.title"),
        category: Category::Indexes,
        engines: roster.engines().filter(|owner| declaration.applies(*owner)).map(|owner| owner.id()).collect(),
        requires: vec![Capability::TableStats],
        description: t!("check.over_indexed.info.description"),
    }
}

check!(
    OverIndexedCheck: over_indexed_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::Tables(culprit_check_kit::evidence::requirements::TableMeasure::Writes)],
);

fn run(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
) -> culprit_model::error::Result<Vec<Finding>> {
    catalog_check(source, scan, CatalogRule::OverIndexed, over_indexed_declaration())
}
