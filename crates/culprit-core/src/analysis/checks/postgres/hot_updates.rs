//! Register the PostgreSQL analysis of heap updates on the admitted scan.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;

use culprit_postgres_knowledge::hot_updates::HotUpdatesDiagnosis;

check!(
    HotUpdatesCheck: culprit_postgres_knowledge::hot_updates::DECLARATION,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::Tables(culprit_check_kit::evidence::requirements::TableMeasure::HotUpdates)],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&HotUpdatesDiagnosis)
}
