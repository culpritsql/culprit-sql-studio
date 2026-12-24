use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings, severity};
use culprit_model::finding::Finding;

use super::*;

/// SQL Server locked the whole table this often in ten days, and `new` times since a scan the day before.
fn escalations(ten_days: f64, new: Option<f64>) -> Vec<Finding> {
    let fixture = crate::tests::healthy().admit();
    let read = EscalationRead {
        earlier: new.map(|_| "2026-10-10T12:00:00Z".into()),
        saved_baseline: false,
        minutes: None,
        tables: vec![TableReading {
            schema: "app".into(),
            table: "orders".into(),
            counts: TableEscalations {
                escalations: ten_days,
                reset: Some(ResetMarker::At(ScanFixture::WINDOW_START.into())),
                ..Default::default()
            },
            delta: new,
            writes: Vec::new(),
            reads: Vec::new(),
            foreign_keys: Vec::new(),
        }],
    };
    findings(&fixture, &LockEscalationsDiagnosis::bind(fixture.contributed(read)))
}

#[test]
fn a_table_that_was_locked_whole_reports() {
    assert_reports("lock-escalations:app.orders", Severity::High, escalations(100.0, Some(10.0)));

    assert_eq!(severity(escalations(1.0, None)), Some(Severity::Low));
    assert_eq!(severity(escalations(2.0, None)), Some(Severity::Medium), "more than one a week");
    assert_eq!(severity(escalations(9.0, None)), Some(Severity::Medium));
    assert_eq!(severity(escalations(10.0, None)), Some(Severity::High), "one a day");
    assert_eq!(severity(escalations(100.0, Some(0.0))), Some(Severity::Low), "none are new");
    assert_eq!(severity(escalations(100.0, Some(1.0))), Some(Severity::High));
}

#[test]
fn a_read_is_suspected_only_while_the_table_is_still_locked_whole() {
    let suspects = |new| {
        let fixture = crate::tests::healthy().query("42", "SELECT total FROM app.orders", |_| {}).admit();
        let read = EscalationRead {
            earlier: Some("2026-10-10T12:00:00Z".into()),
            saved_baseline: false,
            minutes: None,
            tables: vec![TableReading {
                schema: "app".into(),
                table: "orders".into(),
                counts: TableEscalations {
                    escalations: 100.0,
                    reset: Some(ResetMarker::At(ScanFixture::WINDOW_START.into())),
                    ..Default::default()
                },
                delta: Some(new),
                writes: Vec::new(),
                reads: vec![(0, None)],
                foreign_keys: Vec::new(),
            }],
        };
        let found = findings(&fixture, &LockEscalationsDiagnosis::bind(fixture.contributed(read)));
        assert_eq!(found.len(), 1);
        found[0].queries.iter().map(|query| query.id.clone()).collect::<Vec<_>>()
    };
    assert_eq!(suspects(10.0), ["42"]);
    assert_eq!(suspects(0.0), [""; 0]);
}
