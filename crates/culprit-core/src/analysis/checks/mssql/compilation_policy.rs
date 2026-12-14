//! Bind one original Query Store population to the two compiler diagnoses.
use crate::analysis::evidence::Requirement as Evidence;
use crate::{Finding, ResolvedSnapshot, source_id};
use culprit_check_kit::Scan;
use culprit_model::{
    finding::{Category, CheckInfo},
    key, t,
};
use culprit_mssql::pressure_checks::{
    compilation_policy::{CompilationPolicyDiagnosis, ID},
    compilation_queue::CompilationQueueDiagnosis,
    compilations,
};

pub fn compilation_policy_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.compilation_policy.info.title"),
        category: Category::Queries,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.compilation_policy.info.description"),
    })
}

check!(
    CompilationPolicyCheck: compilation_policy_info,
    kit = run,
    evidence = &[Evidence::Source(source_id::QUERY_COMPILATION), Evidence::Incomplete(key!("evidence.compilation_policy_historical"))],
);

pub(crate) fn bind<'a>(
    source: ResolvedSnapshot<'a>,
    scan: &Scan<'a>,
) -> (CompilationQueueDiagnosis<'a>, CompilationPolicyDiagnosis<'a>) {
    let snapshot = source.wire();
    compilations::bind(
        crate::analysis::portable::scan_origin(source, scan.base()),
        crate::facts::mssql::query_compilation(snapshot),
        &snapshot.database_identity(),
        scan,
        crate::CheckEngines::Admitted(source.roster()).plans(),
    )
}

fn run(source: ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let (_, policy) = bind(source, scan);
    crate::analysis::checks::findings_from_diagnosis(source, scan, &policy)
}

#[cfg(test)]
mod tests;
