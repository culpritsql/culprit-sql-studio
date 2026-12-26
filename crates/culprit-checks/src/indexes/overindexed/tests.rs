//! Which writes keep a table's indexes busy, and which of the indexes to look at first.
use super::*;
use crate::tests::admitted_catalog;
use culprit_check_kit::{
    Check,
    test_support::{
        ScanFixture,
        profile::{PROFILE, capabilities},
    },
};
use culprit_model::{
    IndexState, Profile,
    catalog::TableStorage,
    finding::Finding,
    profile::{CapabilityProfile, CatalogProfile},
};

const fn accounting(index_write_accounting: IndexWriteAccounting) -> CapabilityProfile {
    CapabilityProfile { index_write_accounting, ..capabilities(false) }
}
static STATEMENTS: Profile = Profile { capabilities: &accounting(IndexWriteAccounting::Statements), ..PROFILE };
static NON_HOT: Profile = Profile { capabilities: &accounting(IndexWriteAccounting::NonHotRows), ..PROFILE };
static KEEPS_INVALID: Profile = Profile {
    catalog: &CatalogProfile { inactive_index_state: |_| IndexState::Invalid, ..*PROFILE.catalog },
    ..PROFILE
};

/// Seven indexes that are read, on a table that takes 50,000 rows a day for ten days.
fn busy(profile: &'static Profile) -> ScanFixture {
    let table = ScanFixture::of(profile).table("events", |table| table.inserts = Some(500_000.0));
    (0..7).fold(table, |scan, at| scan.index("events", &format!("ix_{at}"), &[&format!("c{at}")], |_| {}))
}

/// Runs the check once: without its own counters the table counts other writes, and these scans lie between the two answers.
fn found(scan: ScanFixture) -> Vec<Finding> {
    let fixture = scan.admit();
    CatalogCheck::bind(admitted_catalog(&fixture, 10.0), CatalogRule::OverIndexed).run(&fixture.scan()).unwrap().listed
}

fn storage(hot_updates: f64) -> TableStorage {
    TableStorage {
        hot_updates: Some(hot_updates),
        new_page_updates: None,
        fillfactor: None,
        bloat_bytes: None,
        counter_hours: None,
        planner_rows: None,
        options: Vec::new(),
        partition_expiry: None,
    }
}

fn metric(finding: &Finding, key: &str) -> Option<f64> {
    let key = format!("check.over_indexed.metric.{key}");
    finding.metrics.iter().find(|metric| metric.key == key).map(|metric| metric.value)
}

/// An update that stays on its page writes no index entry, where the engine counts those.
#[test]
fn updates_that_write_no_index_entry_are_left_out_where_they_are_counted() {
    let updated = |profile, hot: f64, updates: Option<f64>| {
        let scan = busy(profile).with(|fields| {
            fields.tables[0].inserts = Some(500_000.0 - updates.unwrap_or(0.0) + 1.0);
            fields.tables[0].updates = updates;
            fields.tables[0].storage = Some(storage(hot));
        });
        !found(scan).is_empty()
    };
    assert!(updated(&NON_HOT, 1.0, Some(100.0)));
    assert!(!updated(&NON_HOT, 2.0, Some(100.0)));
    assert!(updated(&PROFILE, 2.0, Some(100.0)), "an engine whose every update writes the indexes");
    assert!(updated(&NON_HOT, 2.0, None), "no more than the updates there were");
    let unread = busy(&NON_HOT).with(|fields| fields.tables[0].updates = Some(100.0));
    assert!(!found(unread).is_empty());
}

/// The table's own storage knows how many statements wrote it, whatever rows the counters say.
#[test]
fn writes_come_from_the_rows_own_index_before_the_table_counters() {
    let stored = |primary: bool, writes: Option<f64>| {
        let scan = busy(&STATEMENTS).index("events", "pk_events", &["id"], |index| {
            (index.is_primary_key, index.is_clustered, index.writes) = (primary, !primary, writes);
        });
        found(scan).first().map(|finding| (metric(finding, "secondary"), metric(finding, "statements_per_day")))
    };
    for primary in [true, false] {
        assert_eq!(stored(primary, Some(600_000.0)), Some((Some(7.0), Some(60_000.0))));
        assert_eq!(stored(primary, Some(499_999.0)), None);
        assert_eq!(stored(primary, None), Some((Some(7.0), Some(50_000.0))));
    }
}

#[test]
fn only_this_tables_maintained_indexes_count() {
    let seventh = |change: fn(&mut culprit_model::catalog::IndexStat)| {
        !found(busy(&PROFILE).with(|fields| change(&mut fields.indexes[6]))).is_empty()
    };
    assert!(seventh(|_| {}));
    assert!(seventh(|index| (index.schema, index.table) = ("APP".into(), "Events".into())));
    assert!(!seventh(|index| index.schema = "archive".into()));
    assert!(!seventh(|index| index.table = "invoices".into()));
    assert!(!seventh(|index| index.is_disabled = true), "a disabled index isn't kept up");
    assert!(seventh(|index| (index.is_disabled, index.maintained) = (true, Some(true))));
    assert!(!seventh(|index| index.maintained = Some(false)));
    let partition = busy(&PROFILE).with(|fields| fields.tables[0].partition_of = Some("app.all_events".into()));
    assert!(found(partition).is_empty());
}

/// Counters that ran for less than a day say what they counted, never a rate a day.
#[test]
fn writes_are_said_as_counted_until_a_day_was_watched() {
    let hours = |hours: f64, profile| {
        let scan = busy(profile)
            .with(|fields| fields.tables[0].inserts = Some(100_000.0))
            .pressure(|pressure| pressure.uptime_hours = Some(hours));
        let finding = found(scan).remove(0);
        let keys = ["rows_per_day", "rows", "statements_per_day", "statements"];
        keys.map(|key| metric(&finding, key).is_some())
    };
    assert_eq!(hours(20.0, &PROFILE), [true, false, false, false]);
    assert_eq!(hours(19.0, &PROFILE), [false, true, false, false]);
    assert_eq!(hours(20.0, &STATEMENTS), [false, false, true, false]);
    assert_eq!(hours(19.0, &STATEMENTS), [false, false, false, true]);
}

/// The first index's finding: how bad, how sure, and how many indexes to start with.
fn start(
    profile: &'static Profile,
    change: impl FnOnce(&mut culprit_model::catalog::IndexStat),
) -> (Severity, Confidence, f64) {
    let finding = found(busy(profile).with(|fields| change(&mut fields.indexes[0]))).remove(0);
    (finding.severity, finding.confidence, metric(&finding, "idle").unwrap())
}

const ALL_READ: (Severity, Confidence, f64) = (Severity::Low, Confidence::Low, 0.0);
const ONE_TO_DROP: (Severity, Confidence, f64) = (Severity::Medium, Confidence::Medium, 1.0);

#[test]
fn an_index_to_drop_makes_the_finding_worse_and_surer() {
    assert_eq!(start(&PROFILE, |_| {}), ALL_READ);
    assert_eq!(start(&PROFILE, |index| (index.reads, index.size_bytes) = (Some(0.0), Some(1.0e6))), ONE_TO_DROP);
    assert_eq!(start(&PROFILE, |index| index.columns = vec!["c1".into()]), ONE_TO_DROP, "the same keys as another");
}

/// An index the optimizer can't use, while every write still keeps it up.
#[test]
fn a_disabled_index_that_writes_maintain_is_one_to_drop() {
    let disabled = |profile, change: fn(&mut culprit_model::catalog::IndexStat)| {
        start(profile, |index| {
            (index.is_disabled, index.maintained, index.reads) = (true, Some(true), Some(0.0));
            change(index);
        })
    };
    assert_eq!(disabled(&PROFILE, |_| {}), ONE_TO_DROP);
    assert_eq!(disabled(&PROFILE, |index| index.reads = Some(1.0)), ALL_READ, "it was read while it could be");
    assert_eq!(disabled(&KEEPS_INVALID, |index| index.reads = Some(1.0)), ONE_TO_DROP, "its build failed");
    assert_eq!(disabled(&KEEPS_INVALID, |index| index.is_unique = true), ALL_READ);
    let unseen = |index: &mut culprit_model::catalog::IndexStat| {
        (index.state, index.reads) = (Some(IndexState::MaybeBuilding), None);
    };
    assert_eq!(disabled(&KEEPS_INVALID, unseen), ALL_READ, "nobody could see its build");
    let new =
        |index: &mut culprit_model::catalog::IndexStat| index.created_at_latest = Some("2026-10-10T12:00:00Z".into());
    assert_eq!(disabled(&PROFILE, new), ALL_READ, "someone may still be building it");
    assert_eq!(start(&KEEPS_INVALID, |index| index.maintained = Some(true)), ALL_READ, "it isn't disabled");
}

/// An index too small to drop, or read on another server only, was still not seen being read.
#[test]
fn all_of_them_are_read_only_when_each_one_was() {
    let said = |reads: Option<f64>| {
        let finding = found(busy(&PROFILE).with(|fields| fields.indexes[0].reads = reads)).remove(0);
        assert_eq!(metric(&finding, "idle"), Some(0.0));
        finding.summary.contains(&t!("check.over_indexed.summary.all_read"))
    };
    assert_eq!([Some(1.0), Some(0.0), None].map(said), [true, false, false]);
}

#[test]
fn the_fix_says_what_to_do_with_the_indexes_it_names() {
    let fix = |change: fn(&mut culprit_model::catalog::IndexStat),
               second: fn(&mut culprit_model::catalog::IndexStat)| {
        let finding = found(busy(&PROFILE).with(|fields| {
            change(&mut fields.indexes[0]);
            second(&mut fields.indexes[1]);
        }))
        .remove(0);
        finding.fix.unwrap().summary
    };
    let hidden = |index: &mut culprit_model::catalog::IndexStat| {
        (index.is_disabled, index.maintained, index.reads) = (true, Some(true), Some(0.0));
    };
    let unread = |index: &mut culprit_model::catalog::IndexStat| {
        (index.reads, index.size_bytes) = (Some(0.0), Some(1.0e6));
    };
    assert_eq!(fix(|_| {}, |_| {}), t!("check.over_indexed.fix.review"));
    assert_eq!(fix(hidden, hidden), t!("check.over_indexed.fix.drop_hidden"));
    assert_eq!(fix(hidden, unread), t!("check.over_indexed.fix.hide"));
}
