//! Register the portable network-wait diagnosis against admitted application statements.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_checks::network_wait::NetworkWaitDiagnosis;
use culprit_model::Result;

check!(NetworkWaitCheck: culprit_checks::network_wait::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    context.evaluate(&NetworkWaitDiagnosis)
}

#[cfg(test)]
pub(crate) fn network_wait(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let source = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    run(&crate::analysis::checks::context::CheckContext::new(source, &inputs.scan(&contributions).unwrap()).unwrap())
        .unwrap()
}

#[cfg(test)]
mod tests;
