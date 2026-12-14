//! Register PostgreSQL's worker diagnosis against the admitted application statements.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;

use culprit_postgres_knowledge::worker_shortfall::ParallelWorkerShortfallDiagnosis;

check!(
    ParallelWorkerShortfallCheck: culprit_postgres_knowledge::worker_shortfall::DECLARATION,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::ParallelWorkers)],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&ParallelWorkerShortfallDiagnosis)
}
