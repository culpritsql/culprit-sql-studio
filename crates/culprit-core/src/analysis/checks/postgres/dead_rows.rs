//! Register the PostgreSQL owner's dead-row diagnosis with this snapshot's cleanup evidence.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_check_kit::Contributed;

use culprit_model::SnapshotBase;

use culprit_postgres_knowledge::dead_rows::DeadRowsDiagnosis;

check!(DeadRowsCheck: culprit_postgres_knowledge::dead_rows::DECLARATION, kit = run);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> DeadRowsDiagnosis {
    let origin = crate::analysis::portable::scan_origin(source, base);
    let snapshot = source.wire();
    let configuration = snapshot.postgres_configuration().map(|settings| Contributed::new(origin.clone(), settings));
    DeadRowsDiagnosis::bind(Contributed::new(origin, super::data_cleanup_holders(snapshot)))
        .with_configuration(configuration)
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
