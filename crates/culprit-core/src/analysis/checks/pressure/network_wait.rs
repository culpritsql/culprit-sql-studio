//! Register the portable network-wait diagnosis against admitted application statements.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::network_wait::NetworkWaitDiagnosis;
use culprit_model::finding::CheckInfo;
use culprit_model::waits::WaitClass;
use culprit_model::{Result, t};

pub fn network_wait_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    NetworkWaitDiagnosis::declaration().info(
        engines.roster().engines(),
        t!("check.network_wait.info.title"),
        t!("check.network_wait.info.description"),
    )
}

check!(
    NetworkWaitCheck: network_wait_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Waits(WaitClass::Network))],
);

fn run(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    context.evaluate(&NetworkWaitDiagnosis::bind())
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
