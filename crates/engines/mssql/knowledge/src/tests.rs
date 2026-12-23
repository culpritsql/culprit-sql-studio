//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use culprit_check_kit::test_support::{ScanFixture, checks_without_a_scan};

mod pressure;
mod queries;
mod storage;

/// Checks that only the demo scans make report. Write a scan and drop the line; never add one.
const ONLY_IN_THE_DEMO: &[&str] = &["missing-index"];

/// An empty SQL Server scan with nothing wrong.
pub(crate) fn healthy() -> ScanFixture {
    ScanFixture::of(&culprit_mssql_portable::PROFILE)
}

#[test]
fn every_check_has_a_scan_that_makes_it_report() {
    let missing = checks_without_a_scan(env!("CARGO_MANIFEST_DIR"));
    assert_eq!(missing, ONLY_IN_THE_DEMO, "a check without `assert_reports`, or a line to drop from the list");
}
