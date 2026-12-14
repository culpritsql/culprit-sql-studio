//! Bind the owner JIT check to admitted application statements.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_postgres_knowledge::jit_overhead::JitOverheadDiagnosis;

check!(JitOverheadCheck: culprit_postgres_knowledge::jit_overhead::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&JitOverheadDiagnosis)
}
