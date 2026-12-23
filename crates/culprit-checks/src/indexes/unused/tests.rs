//! What an index nobody reads costs, and what goes with it.
use super::*;
use crate::{
    indexes::{CatalogCheck, CatalogRule},
    tests::admitted_catalog,
};
use culprit_check_kit::test_support::{
    ScanFixture, findings_prepared,
    profile::{PROFILE, capabilities},
    run,
};
use culprit_model::{Profile, finding::Finding, profile::CapabilityProfile};

const GB: f64 = 1024.0 * 1024.0 * 1024.0;

/// An engine that counts the writes to each index.
static COUNTS_INDEX_WRITES: Profile =
    Profile { capabilities: &CapabilityProfile { counts_per_index_writes: true, ..capabilities(false) }, ..PROFILE };

/// An index of 1 MB on `orders` that nobody read.
fn unread(scan: ScanFixture, name: &str, change: impl FnOnce(&mut IndexStat)) -> ScanFixture {
    scan.index("orders", name, &[&format!("{name}_key")], |index| {
        (index.reads, index.size_bytes) = (Some(0.0), Some(1_048_576.0));
        change(index);
    })
}

fn one(profile: &'static Profile, change: impl FnOnce(&mut IndexStat)) -> ScanFixture {
    unread(ScanFixture::of(profile).table("orders", |_| {}), "ix_a", change)
}

fn found(scan: ScanFixture) -> Vec<Finding> {
    findings_prepared(&scan.admit(), |fixture| {
        run(fixture, &CatalogCheck::bind(admitted_catalog(fixture, 10.0), CatalogRule::Unused))
    })
}

fn finding(scan: ScanFixture) -> Finding {
    let mut found = found(scan);
    assert_eq!(found.len(), 1);
    found.remove(0)
}

/// Large, or kept up by many writes: either makes it worse.
#[test]
fn an_unread_index_is_worse_when_it_is_large_or_often_written() {
    // The counters cover ten days.
    let graded = |size: f64, writes: f64| {
        finding(one(&PROFILE, |index| (index.size_bytes, index.writes) = (Some(size), Some(writes)))).severity
    };
    assert_eq!(graded(GB - 1.0, 999_999.0), Severity::Low);
    assert_eq!(graded(GB, 0.0), Severity::Medium);
    assert_eq!(graded(1.0e6, 1_000_000.0), Severity::Medium);

    let table_counted = |rows: f64| {
        let scan = one(&PROFILE, |index| index.writes = None);
        finding(scan.with(|fields| fields.tables[0].inserts = Some(rows))).severity
    };
    assert_eq!(table_counted(999_999.0), Severity::Low);
    assert_eq!(table_counted(1_000_000.0), Severity::Medium);
}

#[test]
fn one_finding_holds_the_unread_indexes_of_a_table() {
    let subjects = |schema: &str, table: &str| {
        let scan = unread(one(&PROFILE, |_| {}), "ix_b", |index| {
            (index.schema, index.table) = (schema.into(), table.into());
        });
        found(scan).len()
    };
    assert_eq!(subjects("app", "orders"), 1);
    assert_eq!(subjects("archive", "orders"), 2);
    assert_eq!(subjects("app", "invoices"), 2);
    let both = finding(unread(one(&PROFILE, |_| {}), "ix_b", |_| {}));
    assert!(both.title.contains('2'), "{}", both.title);
}

/// Some engines count the writes to each index, others only those to its table.
#[test]
fn writes_are_said_of_what_was_counted() {
    let metric = |profile, writes: Option<f64>| {
        let finding = finding(one(profile, |index| index.writes = writes));
        finding.metrics.iter().map(|metric| metric.label.clone()).collect::<Vec<_>>()
    };
    let (of_index, of_table) =
        (t!("check.unused_index.metric.index_writes"), t!("check.unused_index.metric.table_writes"));
    assert!(metric(&COUNTS_INDEX_WRITES, Some(5.0)).contains(&of_index));
    assert!(metric(&COUNTS_INDEX_WRITES, None).contains(&of_table));
    assert!(metric(&PROFILE, Some(5.0)).contains(&of_table));
}

/// An index can't have gone unread for longer than it exists.
#[test]
fn a_young_index_says_since_when_it_exists() {
    let since = |created: &str| {
        let scan = one(&PROFILE, |index| index.created_at_latest = Some(created.into()));
        let finding = finding(scan);
        finding.metrics.iter().find(|metric| metric.key == "common.metric.counting_for").unwrap().value
    };
    let taken_at = culprit_check_kit::settings::parse_epoch_seconds(ScanFixture::TAKEN_AT).unwrap();
    let ago = |days: f64| format::iso_from_epoch(taken_at - days * 86_400.0);
    assert_eq!(since(&ago(8.0)), 8.0);
    assert_eq!(since(&ago(10.0)), 10.0);
    assert_eq!(since(&ago(400.0)), 10.0, "the counters cover ten days");
}

#[test]
fn a_foreign_key_and_the_definitions_come_with_the_advice() {
    let caveats = |change: fn(ScanFixture) -> ScanFixture| finding(change(one(&PROFILE, |_| {}))).caveats.len();
    let plain = caveats(|scan| scan);
    assert_eq!(caveats(|scan| scan.foreign_key("orders", "ix_a_key", "customers", |_| {})), plain + 1);
    assert_eq!(caveats(|scan| scan.foreign_key("orders", "other", "customers", |_| {})), plain);
    let defined = |scan: ScanFixture| {
        scan.with(|fields| fields.indexes[0].definition = Some("CREATE INDEX ix_a ON app.orders (a)".into()))
    };
    assert_eq!(caveats(defined), plain + 1);
}
