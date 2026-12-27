//! What an index nobody reads costs, and what goes with it.
use super::*;
use crate::{
    indexes::{CatalogCheck, CatalogRule},
    tests::{admitted_catalog, catalog_counted_on, writing::WRITES_INDEXES},
};
use culprit_check_kit::test_support::{
    ScanFixture, findings_prepared,
    profile::{PROFILE, capabilities},
    run,
};
use culprit_model::{Profile, catalog::IndexUsageScope, finding::Finding, profile::CapabilityProfile};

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

/// When an index of a scan was created.
fn ago(days: f64) -> String {
    let taken_at = culprit_check_kit::settings::parse_epoch_seconds(ScanFixture::TAKEN_AT).unwrap();
    format::iso_from_epoch(taken_at - days * 86_400.0)
}

/// Nobody has read these indexes since they were created. One is younger than a week, and one has no size.
#[test]
fn what_is_unknown_about_two_tables_hides_nothing_about_a_third() {
    let tables = [("orders", 6.0, Some(GB)), ("items", 30.0, None), ("events", 30.0, Some(GB))];
    let scan = tables.into_iter().fold(ScanFixture::of(&PROFILE), |scan, (table, days, size)| {
        scan.table(table, |_| {}).index(table, "ix_day", &["day"], |index| {
            (index.reads, index.unread_days, index.size_bytes) = (Some(0.0), Some(days), size);
            index.created_at_latest = Some(ago(days));
        })
    });
    assert_eq!(finding(scan).id, "unused-index:app.events");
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

/// Another server may read it, so the finding stays small, names where nobody did and has nothing to run.
#[test]
fn an_index_unread_on_some_servers_is_one_to_look_into() {
    let on = |scope, second: bool| {
        let huge = |index: &mut IndexStat| {
            (index.size_bytes, index.writes) = (Some(10.0 * GB), Some(1.0e9));
            index.created_at_latest = Some(ago(40.0));
        };
        let scan = one(&WRITES_INDEXES, huge);
        let scan = if second { unread(scan, "ix_b", |_| {}) } else { scan }.admit();
        let mut found = findings_prepared(&scan, |fixture| {
            run(fixture, &CatalogCheck::bind(catalog_counted_on(fixture, scope, 40.0), CatalogRule::Unused))
        });
        assert_eq!(found.len(), 1);
        found.remove(0)
    };
    let here = on(IndexUsageScope::ConnectedMember, false);
    assert_eq!((here.severity, here.confidence), (Severity::Low, Confidence::Low));
    assert_eq!(here.title, "ix_a on orders had no reads on this server");
    assert!(here.summary.starts_with("No query has read ix_a on this server "), "{}", here.summary);
    assert!(here.summary.ends_with(" If you have replicas, check them too before you drop it."), "{}", here.summary);
    assert!(here.fix.as_ref().is_some_and(|fix| fix.sql.is_none()) && here.facts.fix_kind.is_none());

    let nodes = on(IndexUsageScope::ObservedMembers, true);
    assert_eq!(nodes.title, "2 indexes on orders had no reads on the cluster's current nodes");
    assert!(
        nodes.summary.ends_with(" If you have replicas, check them too before you drop them."),
        "{}",
        nodes.summary
    );

    let everywhere = on(IndexUsageScope::AllReadMembers, false);
    assert_eq!((everywhere.severity, everywhere.confidence), (Severity::Medium, Confidence::High));
    assert_eq!(everywhere.title, "ix_a on orders is never read");
    assert!(everywhere.fix.as_ref().is_some_and(|fix| fix.sql.is_some()) && everywhere.facts.fix_kind.is_some());
    assert!(!everywhere.summary.contains("replicas"), "{}", everywhere.summary);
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

/// The time between the last capture and a restart isn't in the days, and the writes started over with the counters.
#[test]
fn days_that_a_collector_added_up_are_said_with_what_they_leave_out() {
    let counted = |days: Option<f64>| {
        let scan = one(&WRITES_INDEXES, |index| (index.unread_days, index.writes) = (days, Some(5_000_000.0)));
        let scan = unread(scan, "ix_b", |index| index.unread_days = days.map(|days| days + 3.0)).admit();
        let mut found = findings_prepared(&scan, |fixture| {
            let catalog = catalog_counted_on(fixture, IndexUsageScope::ConnectedMember, 30.0);
            run(fixture, &CatalogCheck::bind(catalog, CatalogRule::Unused))
        });
        assert_eq!(found.len(), 1);
        found.remove(0)
    };
    let added_up = counted(Some(8.9));
    let summary = &added_up.summary;
    assert!(summary.contains(" on this server in the 8 days that were counted"), "{summary}");
    assert!(summary.ends_with(" If you have replicas, check them too before you drop them."), "{summary}");
    assert_eq!(added_up.severity, Severity::Low);
    let metric = |key: &str| added_up.metrics.iter().find(|metric| metric.key == key).map(|metric| metric.value);
    assert_eq!(metric("common.metric.counting_for"), Some(8.9), "the index with the fewest days decides");
    let caveat = t!("check.unused_index.caveat.added_up");
    assert!(added_up.caveats.contains(&caveat) && added_up.caveats.contains(&t!("check.unused_index.caveat.restarts")));

    let of_a_scan = counted(None);
    assert!(!of_a_scan.caveats.contains(&caveat));
    let of_writes = t!("check.unused_index.metric.table_writes");
    let says_writes = |finding: &Finding| finding.metrics.iter().any(|metric| metric.label == of_writes);
    assert!(says_writes(&of_a_scan) && !says_writes(&added_up));
}

/// An index can't have gone unread for longer than it exists.
#[test]
fn a_young_index_says_since_when_it_exists() {
    let since = |created: &str| {
        let scan = one(&PROFILE, |index| index.created_at_latest = Some(created.into()));
        let finding = finding(scan);
        finding.metrics.iter().find(|metric| metric.key == "common.metric.counting_for").unwrap().value
    };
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
    assert_eq!(
        caveats(|scan| scan.source(sources::FOREIGN_KEYS, SourceState::Partial)),
        plain + 1,
        "a key can be missing"
    );
    assert_eq!(caveats(|scan| scan.source(sources::FOREIGN_KEYS, SourceState::Unavailable)), plain + 1);
    let defined = |scan: ScanFixture| {
        scan.with(|fields| fields.indexes[0].definition = Some("CREATE INDEX ix_a ON app.orders (a)".into()))
    };
    assert_eq!(caveats(defined), plain + 1);
}
