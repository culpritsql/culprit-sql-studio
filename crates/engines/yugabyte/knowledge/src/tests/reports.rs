//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use culprit_check_kit::test_support::{ScanFixture, assert_reports, checks_without_a_scan, findings, severity};
use culprit_model::{Counter, CounterStart, NativeQueryIdentity, Severity};

use crate::{
    retries::StatementRetryCounts,
    retry_check::{InternalRetriesDiagnosis, RetryReading},
    statements::node_member,
};

#[test]
fn every_check_has_a_scan_that_makes_it_report() {
    let silent = checks_without_a_scan(env!("CARGO_MANIFEST_DIR"), crate::YugabyteCheck::ALL, &[]);
    assert_eq!(silent, [""; 0], "a check without `assert_reports`");
}

#[test]
fn a_statement_that_yugabyte_keeps_retrying_reports() {
    const NODE: &str = "0123456789abcdef0123456789abcdef";
    let identity = NativeQueryIdentity {
        query_id: "42".into(),
        qualifiers: [("database_oid", "16384"), ("userid", "10"), ("node", NODE)]
            .map(|(key, value)| (key.into(), value.into()))
            .into(),
    };
    let retried = |calls: f64, retries| {
        let fixture = ScanFixture::shipped(&culprit_yugabyte_portable::PROFILE)
            .dating_counters(CounterStart::StatisticsReset)
            .query("42", "UPDATE app.orders SET total = $1 WHERE id = $2", |query| {
                query.executions = calls;
                query.native_identity = Some(identity.clone());
            })
            .admit();
        let reading = RetryReading {
            query_position: 0,
            identity: identity.clone(),
            member: node_member(NODE).unwrap(),
            counts: StatementRetryCounts { total: Some(Counter::new(retries)), conflicts: None, read_restarts: None },
        };
        findings(&fixture, &InternalRetriesDiagnosis::bind(fixture.contributed(vec![reading])))
    };
    assert_reports("internal-retries:42", Severity::Low, retried(1_000.0, 10_000));

    assert_eq!(severity(retried(1_000.0, 499)), None);
    assert_eq!(severity(retried(1_000.0, 500)), Some(Severity::Low));
    assert_eq!(severity(retried(10.0, 9)), None);
    assert_eq!(severity(retried(10.0, 10)), Some(Severity::Low));
    assert_eq!(severity(retried(9.0, 10)), None);
}
