//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use culprit_check_kit::{
    SharedCheck,
    test_support::{ScanFixture, checks_without_a_scan},
};
use culprit_model::CounterStart;

mod pressure;
mod queries;
mod requests;
mod storage;

/// An empty SQL Server scan with nothing wrong.
pub(crate) fn healthy() -> ScanFixture {
    ScanFixture::shipped(&culprit_mssql_portable::PROFILE).dating_counters(CounterStart::ServerStart)
}

#[test]
fn every_check_has_a_scan_that_makes_it_report() {
    let silent = checks_without_a_scan(env!("CARGO_MANIFEST_DIR"), crate::MssqlCheck::ALL, &[SharedCheck::Config]);
    assert_eq!(silent, [""; 0], "a check without `assert_reports`");
}
