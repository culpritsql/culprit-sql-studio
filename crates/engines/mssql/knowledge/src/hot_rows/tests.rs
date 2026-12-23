use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings, severity};
use culprit_model::finding::Finding;

use super::*;

/// Statements waited for the locks of one index: `wait_ms` in all, and what the last day added.
fn lock_waits(wait_ms: f64, last_day: Option<(f64, f64)>) -> Vec<Finding> {
    let fixture = crate::tests::healthy().admit();
    let reading = ContentionRead {
        taken_at: ScanFixture::TAKEN_AT.into(),
        earlier: last_day.map(|_| "2026-10-10T12:00:00Z".into()),
        minutes: None,
        indexes: vec![IndexWaits {
            schema: "app".into(),
            table: "orders".into(),
            name: "pk_orders".into(),
            waits: 1_000.0,
            wait_ms,
            escalations: 0.0,
            delta: last_day,
        }],
        statements: Vec::new(),
    };
    findings(&fixture, &HotRowsDiagnosis::bind(fixture.contributed(reading)))
}

#[test]
fn rows_that_statements_wait_for_report() {
    assert_reports("hot-rows:app.orders", Severity::High, lock_waits(10_000_000.0, Some((1_000.0, 1_000_000.0))));

    assert_eq!(severity(lock_waits(9_999.0, None)), None);
    assert_eq!(severity(lock_waits(10_000.0, None)), Some(Severity::Low));
    assert_eq!(severity(lock_waits(10_000_000.0, None)), Some(Severity::Low), "a total says nothing about a day");
    assert_eq!(severity(lock_waits(10_000_000.0, Some((60.0, 59_999.0)))), Some(Severity::Low));
    assert_eq!(severity(lock_waits(10_000_000.0, Some((60.0, 60_000.0)))), Some(Severity::Medium));
    assert_eq!(severity(lock_waits(10_000_000.0, Some((61.0, 60_000.0)))), Some(Severity::Low), "each wait was short");
    assert_eq!(severity(lock_waits(10_000_000.0, Some((1_000.0, 599_999.0)))), Some(Severity::Low));
    assert_eq!(severity(lock_waits(10_000_000.0, Some((1_000.0, 600_000.0)))), Some(Severity::High));
}
