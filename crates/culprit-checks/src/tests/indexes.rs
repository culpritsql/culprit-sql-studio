use culprit_check_kit::{
    Check,
    settings::parse_epoch_seconds,
    test_support::{
        FixtureScan, ScanFixture, assert_reports, findings_prepared, plan_of, profile, run, severity, step,
    },
};
use culprit_model::{
    Severity,
    catalog::IndexUsageScope,
    finding::{Confidence, Finding},
    format::iso_from_epoch,
    plan::{INDEX_KEEPS_AT_MOST, NodeKind, PortablePlan},
};

use super::{
    admitted_catalog, catalog_counted_on, prepared_scans,
    writing::{LOCKED_BY_A_DROP, WARNING, WRITES_INDEXES},
};
use crate::indexes::{
    CatalogCheck, CatalogRule, catalog::CatalogReview, foreign_keys::ForeignKeyCheck, notes::index_notes,
    scan_heavy::ScanHeavyCheck,
};

const MB: f64 = 1024.0 * 1024.0;

/// Run one catalog rule on indexes whose reads were counted for `watched_days`.
fn catalog(fixture: ScanFixture, rule: CatalogRule, watched_days: f64) -> Vec<Finding> {
    findings_prepared(&fixture.admit(), |fixture| {
        run(fixture, &CatalogCheck::bind(admitted_catalog(fixture, watched_days), rule))
    })
}

/// Two indexes on the same columns, where the one to drop takes `size_bytes`.
fn duplicated(size_bytes: f64) -> ScanFixture {
    ScanFixture::healthy()
        .table("invoices", |_| {})
        .index("invoices", "ix_customer", &["customer_id"], |index| index.size_bytes = Some(size_bytes))
        .index("invoices", "ix_customer_2", &["customer_id"], |index| index.size_bytes = Some(size_bytes))
}

fn duplicate(size_bytes: f64) -> Vec<Finding> {
    catalog(duplicated(size_bytes), CatalogRule::Duplicate, 10.0)
}

/// `orders.customer_id` has no index: the table has `rows`, and its parent deletes `deletes` rows a day.
fn foreign_key(rows: f64, deletes: f64, delete_rule: Option<&str>) -> Vec<Finding> {
    foreign_key_with(rows, deletes, delete_rule, true)
}

fn customer_orders(rows: f64, deletes: f64, delete_rule: Option<&str>) -> ScanFixture {
    ScanFixture::healthy()
        .table("customers", |table| table.deletes = Some(deletes * 10.0))
        .table("orders", |table| table.rows = Some(rows))
        .column("customers", "id", "int")
        .column("orders", "customer_id", "int")
        .foreign_key("orders", "customer_id", "customers", |key| key.delete_rule = delete_rule.map(Into::into))
}

fn foreign_key_with(rows: f64, deletes: f64, delete_rule: Option<&str>, indexes_read: bool) -> Vec<Finding> {
    foreign_keys_of(&customer_orders(rows, deletes, delete_rule).admit(), indexes_read)
}

fn foreign_keys_of(fixture: &FixtureScan, indexes_read: bool) -> Vec<Finding> {
    findings_prepared(fixture, |fixture| {
        let catalog = admitted_catalog(fixture, 10.0);
        run(fixture, &ForeignKeyCheck::bind(catalog, |_| indexes_read, fixture.plans(), fixture.policies()))
    })
}

/// A table read in full `scans` times a day, for `rows_read` rows a day.
fn full_scans(scans: f64, rows_read: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .table("events", |table| {
            table.rows = Some(rows_read / scans);
            table.seq_scans = Some(scans * 10.0);
            table.seq_rows_read = Some(rows_read * 10.0);
        })
        .admit();
    full_scans_of(&fixture)
}

fn full_scans_of(fixture: &FixtureScan) -> Vec<Finding> {
    findings_prepared(fixture, |fixture| run(fixture, &ScanHeavyCheck::bind(&prepared_scans(fixture))))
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

/// Some tables can't lose an index while others work with them. Whoever runs the statement has to read that first.
#[test]
fn every_rule_says_first_that_others_wait_for_its_drop() {
    let warning = culprit_model::i18n::Message::catalog(WARNING, &[]).render();
    let fix = |rule, kind: Option<&str>| {
        let fixture = ScanFixture::of(&WRITES_INDEXES).table("events", |table| {
            (table.inserts, table.kind) = (Some(500_000.0), kind.map(Into::into));
        });
        let read = |reads| move |index: &mut culprit_model::catalog::IndexStat| index.reads = Some(reads);
        let fixture = fixture
            .index("events", "ix_same", &["same"], read(100_000.0))
            .index("events", "ix_same_2", &["same"], read(100_000.0))
            .index("events", "ix_day_note", &["day", "note"], read(10.0))
            .index("events", "ix_day_state_note", &["day", "state", "note"], read(100_000.0))
            .index("events", "ix_unread", &["unread"], |index| {
                // Below 64 KB nobody would miss it, and the rule keeps quiet.
                (index.reads, index.size_bytes) = (Some(0.0), Some(MB));
            })
            .index("events", "ix_a", &["a"], read(100_000.0))
            .index("events", "ix_b", &["b"], read(100_000.0));
        let mut found = catalog(fixture, rule, 10.0);
        assert!(!found.is_empty(), "{rule:?} finds nothing");
        found.remove(0).fix.unwrap()
    };
    use CatalogRule::{Duplicate, OverIndexed, Overlapping, Unused};
    for rule in [Duplicate, Overlapping, OverIndexed, Unused] {
        let (waited_for, other) = (fix(rule, Some(LOCKED_BY_A_DROP)), fix(rule, None));
        assert!(waited_for.sql.is_some() && other.sql.is_some(), "{}", other.summary);
        assert_eq!(waited_for.summary, format!("{warning} {}", other.summary));
    }
}

/// Another server may read the index that is barely read here.
#[test]
fn an_overlap_counted_on_one_server_has_nothing_to_run() {
    let on = |scope| {
        let fixture = ScanFixture::of(&WRITES_INDEXES)
            .table("invoices", |_| {})
            .index("invoices", "ix_customer_note", &["customer_id", "note"], |index| index.reads = Some(10.0))
            .index("invoices", "ix_customer_day_note", &["customer_id", "day", "note"], |_| {});
        findings_prepared(&fixture.admit(), |fixture| {
            run(fixture, &CatalogCheck::bind(catalog_counted_on(fixture, scope, 10.0), CatalogRule::Overlapping))
        })
        .remove(0)
    };
    let caveat = " If you have replicas, check them too before you drop it.";
    let here = on(IndexUsageScope::ConnectedMember);
    assert!(here.fix.as_ref().is_some_and(|fix| fix.sql.is_none()) && here.facts.fix_kind.is_none());
    assert!(here.summary.ends_with(caveat) && here.summary.contains(" times on this server "), "{}", here.summary);
    let everywhere = on(IndexUsageScope::AllReadMembers);
    assert!(everywhere.fix.as_ref().is_some_and(|fix| fix.sql.is_some()) && everywhere.facts.fix_kind.is_some());
    assert!(!everywhere.summary.contains(caveat) && !everywhere.summary.contains("this server"));
}

/// The largest are listed. The others keep their IDs, so nobody takes them for fixed.
#[test]
fn a_server_that_reads_little_lists_its_twenty_largest_unread_indexes() {
    let tables = (0..22).fold(ScanFixture::healthy(), |scan, at| {
        let (table, note, day) = (format!("t{at:02}"), format!("ix_note_{at:02}"), format!("ix_day_{at:02}"));
        let scan = scan.table(&table, |_| {}).index(&table, &note, &["note"], |index| {
            (index.reads, index.size_bytes) = (Some(0.0), Some(f64::from(at + 1) * MB));
        });
        let barely = scan.index(&table, &day, &["day", "state"], |index| {
            (index.reads, index.size_bytes) = (Some(10.0), Some(f64::from(at + 1) * MB));
        });
        barely.index(&table, &format!("ix_wide_{at:02}"), &["day", "note", "state"], |_| {})
    });
    let fixture = tables.admit();
    let listed = |scope, rule| {
        let found = CatalogCheck::bind(catalog_counted_on(&fixture, scope, 10.0), rule).run(&fixture.scan()).unwrap();
        let mut left: Vec<_> = found.unlisted.into_iter().map(culprit_model::FindingId::into_string).collect();
        left.sort();
        (found.listed.len(), left)
    };
    let (here, everywhere) = (IndexUsageScope::ConnectedMember, IndexUsageScope::AllReadMembers);
    assert_eq!(
        listed(here, CatalogRule::Unused),
        (20, vec!["unused-index:app.t00".into(), "unused-index:app.t01".into()])
    );
    let barely = vec!["overlapping-index:app.t00.ix_day_00".into(), "overlapping-index:app.t01.ix_day_01".into()];
    assert_eq!(listed(here, CatalogRule::Overlapping), (20, barely));
    for rule in [CatalogRule::Unused, CatalogRule::Overlapping] {
        assert_eq!(listed(everywhere, rule), (22, Vec::new()), "each of them can go");
    }
}

/// A tool that writes the schema gives every table the same index twice, on any server.
#[test]
fn a_schema_with_every_index_twice_lists_the_twenty_largest_and_not_hundreds() {
    let fixture = (0..22).fold(ScanFixture::healthy(), |scan, at| {
        let table = format!("t{at:02}");
        ["ix_a", "ix_b"].into_iter().fold(scan.table(&table, |_| {}), |scan, name| {
            scan.index(&table, name, &["a"], |index| index.size_bytes = Some(f64::from(at + 1) * MB))
        })
    });
    let fixture = fixture.admit();
    for scope in [IndexUsageScope::ConnectedMember, IndexUsageScope::AllReadMembers] {
        let check = CatalogCheck::bind(catalog_counted_on(&fixture, scope, 10.0), CatalogRule::Duplicate);
        let found = check.run(&fixture.scan()).unwrap();
        let mut left: Vec<_> = found.unlisted.into_iter().map(culprit_model::FindingId::into_string).collect();
        left.sort();
        assert_eq!(found.listed.len(), 20);
        assert_eq!(left, ["duplicate-index:app.t00.ix_b", "duplicate-index:app.t01.ix_b"]);
    }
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
fn a_note_is_as_severe_as_the_finding_it_opens() {
    let note = |fixture: ScanFixture, rule| {
        let fixture = fixture.admit();
        let findings = findings_prepared(&fixture, |fixture| {
            run(fixture, &CatalogCheck::bind(admitted_catalog(fixture, 10.0), rule))
        });
        let (catalog, scan, fields) = (admitted_catalog(&fixture, 10.0), fixture.scan(), fixture.base().fields());
        let review = CatalogReview::new(
            catalog.search_indexes().collect(),
            &fields.foreign_keys,
            catalog.usage(),
            fields.taken_at.as_str(),
            scan.engine().spec(),
        );
        let mut notes = index_notes(&review, "in 10 days", &findings);
        assert_eq!(notes.len(), 1, "{notes:?}");
        let note = notes.remove(0);
        (note.tone, note.finding.map(culprit_model::FindingId::into_string))
    };
    for (size, tone) in [(511.0 * MB, Severity::Low), (512.0 * MB, Severity::Medium)] {
        let expected = (tone, Some("duplicate-index:app.invoices.ix_customer_2".into()));
        assert_eq!(note(duplicated(size), CatalogRule::Duplicate), expected);
    }
    for (size, tone) in [(1023.0 * MB, Severity::Low), (1024.0 * MB, Severity::Medium)] {
        assert_eq!(note(unread(size), CatalogRule::Unused), (tone, Some("unused-index:app.invoices".into())));
    }
    let disabled = ScanFixture::healthy()
        .table("invoices", |_| {})
        .index("invoices", "ix_note", &["note"], |index| index.is_disabled = true);
    assert_eq!(note(disabled, CatalogRule::Unused), (Severity::Low, None));
}

/// The plan of a statement that reads `app.orders` in full and keeps `kept` of its rows for `customer_id`.
fn full_read(kept: f64) -> PortablePlan {
    let mut scan = step(NodeKind::Scan, 100_000.0 * kept);
    scan.predicate = Some("customer_id = 7".into());
    scan.table_rows = Some(100_000.0);
    plan_of(profile::ID, scan, "app", "orders")
}

/// The statements behind the full reads are said to cost something from half a percent of the database's time.
#[test]
fn full_scans_are_weighed_by_the_statements_behind_them() {
    let share = |of_all: f64| {
        let fixture = ScanFixture::healthy()
            .table("orders", |table| {
                table.rows = Some(100_000.0);
                table.seq_scans = Some(1_000_000.0);
                table.seq_rows_read = Some(1.0e11);
            })
            .query("orders", "SELECT id FROM app.orders WHERE customer_id = 7", |query| {
                query.plan = Some(plan_of(profile::ID, step(NodeKind::Scan, 1.0), "app", "orders"));
                query.total_time_ms = 1_000.0 * of_all;
            })
            .other_work(1_000.0 - 1_000.0 * of_all)
            .admit();
        full_scans_of(&fixture)[0].impact.db_time_share
    };
    assert_eq!(share(0.005), Some(0.005));
    assert_eq!(share(0.0049), None);
}

/// An index on the key would leave a statement as slow as it is when most rows match.
#[test]
fn a_foreign_key_slows_only_statements_an_index_would_help() {
    let slowed = |kept: f64| {
        let fixture = customer_orders(100_000.0, 0.0, None)
            .query("orders", "SELECT id FROM app.orders WHERE customer_id = 7", |query| {
                query.plan = Some(full_read(kept));
            })
            .admit();
        foreign_keys_of(&fixture, true)[0].queries.len()
    };
    assert_eq!(slowed(INDEX_KEEPS_AT_MOST), 1);
    assert_eq!(slowed(INDEX_KEEPS_AT_MOST + 0.01), 0);
}

/// Unread for a month says more than for a week, and an index can't go unread for longer than it exists.
#[test]
fn an_unread_index_is_judged_by_how_long_it_was_watched() {
    let confidence = |watched_days: f64, age_days: Option<f64>| {
        let taken_at = parse_epoch_seconds(ScanFixture::TAKEN_AT).unwrap();
        let created = age_days.map(|days| iso_from_epoch(taken_at - days * 86_400.0));
        let fixture = unread(100.0 * MB).with(|fields| fields.indexes[0].created_at_latest = created);
        let found = catalog(fixture, CatalogRule::Unused, watched_days);
        found.first().map(|finding| finding.confidence)
    };
    assert_eq!(confidence(29.9, None), Some(Confidence::Medium));
    assert_eq!(confidence(30.0, None), Some(Confidence::Medium), "nobody knows how old it is");
    assert_eq!(confidence(30.0, Some(30.0)), Some(Confidence::High));
    assert_eq!(confidence(60.0, Some(6.9)), None);
    assert_eq!(confidence(60.0, Some(7.0)), Some(Confidence::Medium));
    assert_eq!(confidence(60.0, Some(30.0)), Some(Confidence::High));
    assert_eq!(confidence(29.9, Some(90.0)), Some(Confidence::Medium));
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

    assert_eq!(severity(full_scans(49.0, 1e8)), None);
    assert_eq!(severity(full_scans(50.0, 9.9e7)), None);
    assert_eq!(severity(full_scans(50.0, 1e8)), Some(Low));
    assert_eq!(severity(full_scans(2_001.0, 1e8)), None, "a table under 50,000 rows");
    assert_eq!(severity(full_scans(2_000.0, 1e8)), Some(Low));
    // Rows alone never make it worse: nothing here says how much of the database's time they take.
    assert_eq!(severity(full_scans(100_000.0, 1e12)), Some(Low));
}
