//! Bind the owner JIT check to admitted application statements.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_model::finding::CheckInfo;
use culprit_model::t;
use culprit_postgres_knowledge::jit_overhead::JitOverheadDiagnosis;

pub fn jit_overhead_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_postgres_knowledge::jit_overhead::DECLARATION.info(
        engines.roster().engines(),
        t!("check.jit_overhead.info.title"),
        t!("check.jit_overhead.info.description"),
    )
}

check!(JitOverheadCheck: jit_overhead_info, kit = run, evidence = &[Evidence::Query(QueryMeasure::Jit)]);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&JitOverheadDiagnosis)
}
