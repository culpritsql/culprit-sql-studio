use culprit_check_kit::test_support::ScanFixture;

use super::*;

/// A 1 GB table of 32 KB documents, and one statement that reads whole rows `runs` times a day.
fn severity(runs: f64) -> Severity {
    let fixture = ScanFixture::healthy()
        .table("documents", |table| {
            table.rows = Some(32.0 * 1024.0);
            table.in_row_bytes = Some(0.1 * GB);
            table.lob_bytes = Some(0.9 * GB);
        })
        .query("read", "SELECT body FROM app.documents WHERE id = 7", |query| {
            query.executions = runs * 10.0;
            query.rows = Some(query.executions);
            query.logical_reads = Some(query.executions * 60.0);
        })
        .admit();
    let check = LargeRowsDiagnosis::bind(fixture.origin(), fixture.plans(), fixture.policies());
    let findings = culprit_check_kit::test_support::findings(&fixture, &check);
    let [finding] = findings.as_slice() else { panic!("one table, {} findings", findings.len()) };
    assert_eq!(finding.queries.len(), 1);
    finding.severity
}

#[test]
fn a_thousand_whole_row_runs_a_day_make_a_table_worse() {
    assert_eq!(severity(999.0), Severity::Low);
    assert_eq!(severity(1_000.0), Severity::Medium);
}
