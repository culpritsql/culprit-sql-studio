//! Register PostgreSQL's worker diagnosis against the admitted application statements.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_postgres_knowledge::worker_shortfall::ParallelWorkerShortfallDiagnosis;

check!(ParallelWorkerShortfallCheck: culprit_postgres_knowledge::worker_shortfall::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&ParallelWorkerShortfallDiagnosis)
}
