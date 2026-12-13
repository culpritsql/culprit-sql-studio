//! Register the portable network-wait diagnosis against admitted application statements.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::network_wait::NetworkWaitDiagnosis;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::waits::WaitClass;
use culprit_model::{CheckId, Result, t};

const ID: &str = "network-wait";

pub fn network_wait_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.network_wait.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|_| true),
        requires: vec![],
        description: t!("check.network_wait.info.description"),
    }
}

check!(
    NetworkWaitCheck: network_wait_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Waits(WaitClass::Network))],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> NetworkWaitDiagnosis {
    NetworkWaitDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        crate::analysis::portable::application_queries(source, scan.base()),
        crate::analysis::support::query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&bind(source, scan)])?.into_iter().map(Finding::from).collect())
}

#[cfg(test)]
pub(crate) fn network_wait(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let source = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    run(source, &inputs.scan(&contributions).unwrap()).unwrap()
}

#[cfg(test)]
mod tests;
