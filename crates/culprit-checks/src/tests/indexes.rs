use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{Severity, finding::Finding};

use super::admitted_catalog;
use crate::{
    indexes::{
        CatalogCheck, CatalogRule, filter_groups::PreparedScans, foreign_keys::ForeignKeyCheck,
        scan_heavy::ScanHeavyCheck,
    },
    test_scan::{assert_reports, findings, severity},
};

const MB: f64 = 1024.0 * 1024.0;

/// Run one catalog rule on indexes whose reads were counted for `watched_days`.
fn catalog(fixture: ScanFixture, rule: CatalogRule, watched_days: f64) -> Vec<Finding> {
    let fixture = fixture.admit();
    findings(&fixture, &CatalogCheck::bind(admitted_catalog(&fixture, watched_days), rule))
}

/// Two indexes on the same columns, where the one to drop takes `size_bytes`.
fn duplicate(size_bytes: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .table("invoices", |_| {})
        .index("invoices", "ix_customer", &["customer_id"], |index| index.size_bytes = Some(size_bytes))
        .index("invoices", "ix_customer_2", &["customer_id"], |index| index.size_bytes = Some(size_bytes));
    catalog(fixture, CatalogRule::Duplicate, 10.0)
}

/// `orders.customer_id` has no index: the table has `rows`, and its parent deletes `deletes` rows a day.
fn foreign_key(rows: f64, deletes: f64, delete_rule: Option<&str>) -> Vec<Finding> {
    foreign_key_with(rows, deletes, delete_rule, true)
}

fn foreign_key_with(rows: f64, deletes: f64, delete_rule: Option<&str>, indexes_read: bool) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .table("customers", |table| table.deletes = Some(deletes * 10.0))
        .table("orders", |table| table.rows = Some(rows))
        .column("customers", "id", "int")
        .column("orders", "customer_id", "int")
        .foreign_key("orders", "customer_id", "customers", |key| key.delete_rule = delete_rule.map(Into::into))
        .admit();
    let catalog = admitted_catalog(&fixture, 10.0);
    findings(&fixture, &ForeignKeyCheck::bind(catalog, |_| indexes_read, fixture.plans(), fixture.policies()))
}

/// A table of 50,000 rows read in full `scans` times a day, for `rows_read` rows a day.
fn full_scans(scans: f64, rows_read: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .table("events", |table| {
            table.rows = Some(50_000.0);
            table.seq_scans = Some(scans * 10.0);
            table.seq_rows_read = Some(rows_read * 10.0);
        })
        .admit();
    let scan = fixture.scan();
    let scans = PreparedScans::admit(admitted_catalog(&fixture, 10.0), &scan, fixture.roster(), |_, _| true).unwrap();
    findings(&fixture, &ScanHeavyCheck::bind(&scans))
}

fn unread(size_bytes: f64) -> ScanFixture {
    ScanFixture::healthy().table("invoices", |_| {}).index("invoices", "ix_note", &["note"], |index| {
        index.reads = Some(0.0);
        index.size_bytes = Some(size_bytes);
    })
}

/// Secondary indexes the workload reads, on a table that takes `writes` rows a day.
fn written(indexes: usize, writes: f64) -> ScanFixture {
    let table = ScanFixture::healthy().table("events", |table| table.inserts = Some(writes * 10.0));
    (0..indexes).fold(table, |scan, at| scan.index("events", &format!("ix_{at}"), &[&format!("c{at}")], |_| {}))
}

#[test]
fn index_checks_report() {
    assert_reports("duplicate-index:app.invoices.ix_customer_2", Severity::Medium, duplicate(512.0 * MB));
    assert_reports(
        "over-indexed:app.events",
        Severity::Low,
        catalog(written(7, 50_000.0), CatalogRule::OverIndexed, 10.0),
    );
    assert_reports("overlapping-index:app.invoices.ix_customer_note", Severity::Low, {
        let fixture = ScanFixture::healthy()
            .table("invoices", |_| {})
            .index("invoices", "ix_customer_note", &["customer_id", "note"], |index| index.reads = Some(10.0))
            .index("invoices", "ix_customer_day_note", &["customer_id", "day", "note"], |_| {});
        catalog(fixture, CatalogRule::Overlapping, 10.0)
    });
    assert_reports("scan-heavy:app.events", Severity::Low, full_scans(20_000.0, 1e9));
    assert_reports("unindexed-fk:app.orders(customer_id)", Severity::Medium, foreign_key(1_000_000.0, 100.0, None));
    assert_reports("unused-index:app.invoices", Severity::Low, catalog(unread(100.0 * MB), CatalogRule::Unused, 10.0));
}

#[test]
fn an_index_is_unused_only_after_a_week_of_counting() {
    let unread = |size, days| severity(catalog(unread(size), CatalogRule::Unused, days));
    assert_eq!(unread(100.0 * MB, 6.9), None);
    assert_eq!(unread(100.0 * MB, 7.0), Some(Severity::Low));
    assert_eq!(unread(1023.0 * MB, 7.0), Some(Severity::Low));
    assert_eq!(unread(1024.0 * MB, 7.0), Some(Severity::Medium));
}

#[test]
fn a_table_is_over_indexed_from_seven_indexes_and_fifty_thousand_writes_a_day() {
    for (indexes, writes, reported) in [(7, 50_000.0, true), (6, 50_000.0, false), (7, 49_999.0, false)] {
        let found = catalog(written(indexes, writes), CatalogRule::OverIndexed, 10.0);
        assert_eq!(!found.is_empty(), reported, "{indexes} indexes, {writes} writes a day");
    }
}

/// The first value of each rule that reports, or reports worse, beside the last that doesn't.
#[test]
fn index_checks_change_their_mind_at_the_stated_values() {
    use Severity::{Low, Medium};

    assert_eq!(severity(duplicate(511.0 * MB)), Some(Low));
    assert_eq!(severity(duplicate(512.0 * MB)), Some(Medium));

    assert_eq!(severity(foreign_key(9_999.0, 100.0, None)), None);
    assert_eq!(severity(foreign_key(10_000.0, 100.0, None)), Some(Low));
    assert_eq!(severity(foreign_key(999_999.0, 100.0, None)), Some(Low));
    assert_eq!(severity(foreign_key(1_000_000.0, 99.0, None)), Some(Low));
    assert_eq!(severity(foreign_key(1_000_000.0, 100.0, None)), Some(Medium));
    // A cascade reads the table for every row the parent deletes, so one delete is enough.
    assert_eq!(severity(foreign_key(99_999.0, 1.0, Some("CASCADE"))), Some(Low));
    assert_eq!(severity(foreign_key(100_000.0, 1.0, Some("CASCADE"))), Some(Medium));
    assert_eq!(severity(foreign_key(100_000.0, 0.0, Some("CASCADE"))), Some(Low));

    let unread = foreign_key_with(1_000_000.0, 100.0, None, false);
    assert_eq!(severity(unread), None, "an index may be there, but nobody read them");

    assert_eq!(severity(full_scans(49.0, 5e6)), None);
    assert_eq!(severity(full_scans(100.0, 4.9e6)), None);
    assert_eq!(severity(full_scans(100.0, 5e6)), Some(Low));
    // Rows alone never make it worse: nothing here says how much of the database's time they take.
    assert_eq!(severity(full_scans(100_000.0, 1e12)), Some(Low));
}
