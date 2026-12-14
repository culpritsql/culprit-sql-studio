//! Register PostgreSQL's worker diagnosis against the admitted application statements.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_model::finding::CheckInfo;
use culprit_model::t;
use culprit_postgres_knowledge::worker_shortfall::ParallelWorkerShortfallDiagnosis;

pub fn parallel_worker_shortfall_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_postgres_knowledge::worker_shortfall::DECLARATION.info(
        engines.roster().engines(),
        t!("check.worker_shortfall.info.title"),
        t!("check.worker_shortfall.info.description"),
    )
}

check!(
    ParallelWorkerShortfallCheck: parallel_worker_shortfall_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::ParallelWorkers)],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&ParallelWorkerShortfallDiagnosis)
}
