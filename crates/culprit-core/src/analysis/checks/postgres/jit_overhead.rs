//! Bind the owner JIT check to admitted application statements.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, SnapshotBase, t};
use culprit_postgres_knowledge::jit_overhead::JitOverheadDiagnosis;

pub fn jit_overhead_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: CheckId::parse("jit-overhead").expect("declared check ID"),
        title: t!("check.jit_overhead.info.title"),
        category: Category::Queries,
        engines: vec![culprit_portable_roster::engine_ids::POSTGRES],
        requires: vec![],
        description: t!("check.jit_overhead.info.description"),
    })
}

check!(JitOverheadCheck: jit_overhead_info, kit = run, evidence = &[Evidence::Query(QueryMeasure::Jit)]);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> JitOverheadDiagnosis {
    JitOverheadDiagnosis::bind(
        crate::analysis::portable::application_queries(source, base),
        crate::analysis::support::query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}
