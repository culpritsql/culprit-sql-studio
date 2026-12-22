//! Run one check on a fixture scan through the admission and registry production uses.

use culprit_check_kit::{Check, test_support::FixtureScan};
use culprit_model::{Severity, finding::Finding};

pub(crate) fn findings(fixture: &FixtureScan, check: &dyn Check) -> Vec<Finding> {
    let scan = crate::open_scan(fixture.roster(), fixture.base(), fixture.contributions()).unwrap();
    let scan = scan.with_analysis_policies(fixture.policies()).with_file_stamps(Some(fixture.file_stamps()));
    crate::analyze(&scan, fixture.roster(), &[check]).unwrap()
}

/// The check reports this one finding and nothing else. `every_check_has_a_scan_that_makes_it_report` looks for these
/// calls.
#[track_caller]
pub(crate) fn assert_reports(finding: &str, severity: Severity, found: Vec<Finding>) {
    let found: Vec<_> = found.iter().map(|finding| (finding.id.as_str(), finding.severity)).collect();
    assert_eq!(found, [(finding, severity)]);
}

/// How bad the one thing a check found is, or that it found nothing.
#[track_caller]
pub(crate) fn severity(found: Vec<Finding>) -> Option<Severity> {
    assert!(found.len() <= 1, "{} findings", found.len());
    found.first().map(|finding| finding.severity)
}
