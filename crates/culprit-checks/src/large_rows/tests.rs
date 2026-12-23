use culprit_check_kit::test_support::ScanFixture;
use culprit_model::finding::Finding;

use super::*;

/// A 1 GB table of 32 KB documents.
fn documents() -> ScanFixture {
    ScanFixture::healthy().table("documents", |table| {
        table.rows = Some(32.0 * 1024.0);
        table.data_bytes = Some(GB);
        table.in_row_bytes = Some(0.1 * GB);
        table.lob_bytes = Some(0.9 * GB);
    })
}

fn severity(fixture: ScanFixture, readers: usize) -> Severity {
    let finding = finding(fixture);
    assert_eq!(finding.queries.len(), readers);
    finding.severity
}

fn finding(fixture: ScanFixture) -> Finding {
    let fixture = fixture.admit();
    let check = LargeRowsDiagnosis::bind(fixture.origin(), fixture.plans(), fixture.policies());
    let findings = culprit_check_kit::test_support::findings(&fixture, &check);
    let Ok([finding]) = <[_; 1]>::try_from(findings) else { panic!("one table has one finding") };
    finding
}

/// One statement read whole rows `runs` times in `hours`.
fn read(runs: f64, hours: f64) -> Severity {
    let read = documents().query("read", "SELECT body FROM app.documents WHERE id = 7", |query| {
        query.executions = runs;
        query.rows = Some(query.executions);
        query.logical_reads = Some(query.executions * 60.0);
    });
    severity(read.workload(|workload| workload.window_hours = Some(hours)), 1)
}

/// The table was `then` gigabytes in a scan `hours` before this one.
fn grew(then: f64, hours: f64) -> Severity {
    severity(since(documents(), then, hours), 0)
}

/// The same documents in half a gigabyte, which was `then` a day before.
fn half_grew(then: f64) -> Severity {
    let half = documents().with(|fields| {
        let table = &mut fields.tables[0];
        table.rows = table.rows.map(|rows| rows / 2.0);
        table.data_bytes = Some(0.5 * GB);
        table.in_row_bytes = Some(0.05 * GB);
        table.lob_bytes = Some(0.45 * GB);
    });
    severity(since(half, then, 24.0), 0)
}

fn since(scan: ScanFixture, then: f64, hours: f64) -> ScanFixture {
    let taken_at = format::epoch_seconds(ScanFixture::TAKEN_AT).unwrap() - hours * 3_600.0;
    let before = SizeBaseline {
        taken_at: format::iso_from_epoch(taken_at),
        tables: [("app.documents".to_owned(), then * GB)].into(),
        reference: None,
    };
    scan.with(|fields| fields.sizes_before = Some(before))
}

#[test]
fn a_thousand_whole_row_runs_a_day_make_a_table_worse() {
    assert_eq!(read(9_990.0, 240.0), Severity::Low);
    assert_eq!(read(10_000.0, 240.0), Severity::Medium);
    // Up to a day, a thousand runs are enough. In two they are half as many a day.
    assert_eq!(read(1_000.0, 0.5), Severity::Medium);
    assert_eq!(read(999.0, 0.5), Severity::Low);
    assert_eq!(read(1_999.0, 48.0), Severity::Low);
    assert_eq!(read(2_000.0, 48.0), Severity::Medium);
}

#[test]
fn a_table_that_grows_a_tenth_a_day_is_worse() {
    assert_eq!(grew(0.91, 24.0), Severity::Low);
    assert_eq!(grew(0.89, 24.0), Severity::Medium);
    assert_eq!(grew(0.79, 48.0), Severity::Medium);
    assert_eq!(grew(0.81, 48.0), Severity::Low);
    // Under an hour apart, two sizes say nothing about a day.
    assert_eq!(grew(0.5, 0.9), Severity::Low);
    // Half a gigabyte grows by a tenth sooner than by the hundred megabytes a day that matter.
    assert_eq!(half_grew(0.41), Severity::Low);
    assert_eq!(half_grew(0.4), Severity::Medium);
}

#[test]
fn growth_is_said_per_day_only_after_most_of_one() {
    let summary = |hours: f64| finding(since(documents(), 0.5, hours)).summary;
    assert!(summary(20.0).contains(" a day."), "{}", summary(20.0));
    assert!(summary(19.0).contains(" in the 19 hours since "), "{}", summary(19.0));
}

/// Pages of an index or of small rows say nothing about the documents.
#[test]
fn a_statement_reads_whole_rows_from_fifty_pages_and_sixteen_a_row() {
    let reads = |pages: f64, rows: f64, readers: usize| {
        let scan = documents().query("read", "SELECT body FROM app.documents WHERE id = 7", |query| {
            query.rows = Some(query.executions * rows);
            query.logical_reads = Some(query.executions * pages);
        });
        severity(scan, readers)
    };
    reads(50.0, 1.0, 1);
    reads(49.0, 1.0, 0);
    reads(160.0, 10.0, 1);
    reads(159.0, 10.0, 0);
}
