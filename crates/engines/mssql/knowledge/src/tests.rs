//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use culprit_check_kit::test_support::ScanFixture;
use culprit_model::Roster;

mod pressure;

/// An empty SQL Server scan with nothing wrong.
fn healthy() -> ScanFixture {
    let roster = Roster::new([&culprit_mssql_portable::PROFILE], &[]).unwrap();
    ScanFixture::on(roster.require(&crate::ID).unwrap())
}
