//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use culprit_check_kit::test_support::{ScanFixture, assert_reports, checks_without_a_scan, findings, severity};
use culprit_model::Severity;

use crate::{
    evidence::{ClickHouseObservation, ClickHouseReplica},
    health::check,
};

#[test]
fn every_check_has_a_scan_that_makes_it_report() {
    let silent = checks_without_a_scan(env!("CARGO_MANIFEST_DIR"), crate::ClickhouseCheck::ALL, &[]);
    assert_eq!(silent, [""; 0], "a check without `assert_reports`");
}

#[test]
fn a_replica_that_lags_or_refuses_writes_reports() {
    let replica = |queue_size, delay_seconds, is_readonly| {
        let point = ClickHouseObservation::Replica(ClickHouseReplica {
            node: "n1".into(),
            database: "app".into(),
            table: "orders".into(),
            replica_name: "r1".into(),
            is_readonly,
            is_session_expired: 0,
            queue_size,
            oldest_seconds: 0,
            absolute_delay: delay_seconds,
            read_seconds: 0,
            readonly_start_seconds: None,
        });
        let fixture = ScanFixture::shipped(&culprit_clickhouse_portable::PROFILE).admit();
        findings(&fixture, &check::bind(fixture.origin(), vec![&point]))
    };
    assert_reports(
        "clickhouse-health:fde2ffd40620a3680154e31c3f6df14741d2754b8ae29bf108c4bbeae1f6bede",
        Severity::High,
        replica(0, 0, 1),
    );

    assert_eq!(severity(replica(10, 299, 0)), None);
    assert_eq!(severity(replica(10, 300, 0)), Some(Severity::Medium));
    assert_eq!(severity(replica(0, 300, 0)), None, "nothing is left to fetch");
}
