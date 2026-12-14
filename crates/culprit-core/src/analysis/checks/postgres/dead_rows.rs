//! Register the PostgreSQL owner's dead-row diagnosis with this snapshot's cleanup evidence.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Contributed;
use culprit_check_kit::evidence::requirements::TableMeasure;
use culprit_model::finding::CheckInfo;
use culprit_model::{SnapshotBase, t};
use culprit_postgres_knowledge::dead_rows::DeadRowsDiagnosis;

pub fn dead_rows_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_postgres_knowledge::dead_rows::DECLARATION.info(
        engines.roster().engines(),
        t!("check.dead_rows.info.title"),
        t!("check.dead_rows.info.description"),
    )
}

check!(
    DeadRowsCheck: dead_rows_info,
    kit = run,
    evidence = &[Evidence::Tables(TableMeasure::DeadRows), Evidence::Settings],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> DeadRowsDiagnosis {
    DeadRowsDiagnosis::bind(Contributed::new(
        crate::analysis::portable::scan_origin(source, base),
        super::super::maintenance::data_cleanup_holders(source.wire()),
    ))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}

#[cfg(test)]
pub(crate) fn dead_rows(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let source = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    run(&crate::analysis::checks::context::CheckContext::new(source, &inputs.scan(&contributions).unwrap()).unwrap())
        .unwrap()
}
