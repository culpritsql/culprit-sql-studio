//! Register PostgreSQL's worker diagnosis against the admitted application statements.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, SnapshotBase, t};
use culprit_postgres_knowledge::worker_shortfall::ParallelWorkerShortfallDiagnosis;

const ID: &str = "parallel-worker-shortfall";

pub fn parallel_worker_shortfall_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.worker_shortfall.info.title"),
        category: Category::Queries,
        engines: vec![culprit_portable_roster::engine_ids::POSTGRES],
        requires: vec![],
        description: t!("check.worker_shortfall.info.description"),
    })
}

check!(
    ParallelWorkerShortfallCheck: parallel_worker_shortfall_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::ParallelWorkers)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> ParallelWorkerShortfallDiagnosis {
    ParallelWorkerShortfallDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        crate::analysis::portable::application_queries(source, base),
        crate::analysis::support::query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&bind(source, scan.base())])?
        .into_iter()
        .map(Finding::from)
        .collect())
}
