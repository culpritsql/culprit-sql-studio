//! Bind the owner JIT check to admitted application statements.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;

use culprit_postgres_knowledge::jit_overhead::JitOverheadDiagnosis;

check!(JitOverheadCheck: culprit_postgres_knowledge::jit_overhead::DECLARATION, kit = run, evidence = &[Evidence::Query(QueryMeasure::Jit)]);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&JitOverheadDiagnosis)
}
