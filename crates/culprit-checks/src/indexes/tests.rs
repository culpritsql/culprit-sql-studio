//! What every index check asks of the catalog it was given.
use super::*;
use crate::tests::{
    admitted_catalog, catalog_counted_on,
    writing::{BUILDS_CONCURRENTLY, WRITES_INDEXES},
};
use culprit_check_kit::{
    engine_policy::{AnalysisPolicies, EngineAnalysisPolicy, ForeignKeyWords},
    index_remedy::{IndexCatalog, IndexShape},
    test_support::{ScanFixture, findings_prepared, profile::PROFILE, run},
};
use culprit_model::{AdviceSql, Profile, catalog::IndexUsageScope};

/// Only the scan that the catalog came from can be checked with it, and only as the engine that reviewed it.
#[test]
fn a_catalog_answers_only_for_its_own_scan() {
    let scan = |profile: &'static Profile| ScanFixture::of(profile).table("orders", |_| {}).admit();
    let (own, same, writes) = (scan(&PROFILE), scan(&PROFILE), scan(&WRITES_INDEXES));
    let catalog = admitted_catalog(&own, 10.0);
    assert!(catalog.require_scan(&own.scan()).is_ok());
    assert!(catalog.require_scan(&same.scan()).is_err(), "another scan with the same rows");
    let other = AdmittedCatalog { base: writes.base(), ..catalog };
    assert!(other.require_scan(&writes.scan()).is_err(), "reviewed for another engine");
}

/// One script does one thing: it hides the indexes or drops them, and it covers all of them.
#[test]
fn indexes_share_an_action_only_when_all_have_it() {
    let sql = || WRITES_INDEXES.dialect().drop_index_advice("app", "orders", "ix_a");
    let shared = |actions: &[(Option<AdviceSql>, FixActionKind)]| {
        let removal = |sql: &Option<AdviceSql>| sql.clone().map_or_else(IndexRemoval::default, IndexRemoval::hide);
        let actions: Vec<_> =
            actions.iter().map(|(sql, role)| IndexCleanup { removal: removal(sql), role: *role }).collect();
        shared_cleanup_role(actions.iter())
    };
    use FixActionKind::{AlterIndex, DropIndex};
    assert_eq!(shared(&[]), None);
    assert_eq!(shared(&[(None, DropIndex)]), None);
    assert_eq!(shared(&[(sql(), DropIndex)]), Some(DropIndex));
    assert_eq!(shared(&[(sql(), AlterIndex), (sql(), AlterIndex)]), Some(AlterIndex));
    assert_eq!(shared(&[(sql(), DropIndex), (sql(), AlterIndex)]), None);
    assert_eq!(shared(&[(sql(), DropIndex), (None, DropIndex)]), None);
}

/// An index may go when nothing read it, or when another one does its work.
#[test]
fn an_index_that_can_go_is_unread_or_covered() {
    let fixture = ScanFixture::healthy()
        .table("orders", |_| {})
        .index("orders", "ix_unread", &["a"], |index| (index.reads, index.size_bytes) = (Some(0.0), Some(1_048_576.0)))
        .index("orders", "ix_part", &["b"], |_| {})
        .index("orders", "ix_whole", &["b", "c"], |_| {})
        .admit();
    for scope in [IndexUsageScope::AllReadMembers, IndexUsageScope::ConnectedMember] {
        let catalog = catalog_counted_on(&fixture, scope, 10.0);
        assert_eq!([0, 1, 2, 3].map(|at| catalog.covered_drop(at)), [Some(true), Some(true), Some(false), None]);
    }
}

/// A table that is missing from the catalog was dropped only if its statements are all history too.
#[test]
fn an_index_is_advised_unless_its_table_is_gone() {
    let fixture = ScanFixture::healthy()
        .table("orders", |_| {})
        .query("old", "SELECT * FROM app.removed WHERE a = 1", |q| {
            (q.first_seen, q.last_seen) = (Some(ScanFixture::WINDOW_START.into()), Some("2026-10-08T12:00:00Z".into()));
        })
        .query("new", "SELECT * FROM app.removed WHERE a = 2", |_| {})
        .admit();
    let catalog = admitted_catalog(&fixture, 10.0);
    let gone = |table: &str, linked: &[usize]| {
        let equality = ["a".to_owned()];
        let shape = IndexShape { schema: "app", table, equality: &equality, inequality: &[], include: &[] };
        let linked: Vec<_> = linked.iter().map(|&at| &fixture.base().queries()[at]).collect();
        let fix = catalog.remedy(shape, &linked, fixture.policies()).fix;
        fix.summary == t!("common.new_index.table_gone", table = format!("app.{table}"))
    };
    assert!(gone("removed", &[0]));
    assert!(!gone("removed", &[1]) && !gone("removed", &[0, 1]), "a statement still uses it");
    assert!(!gone("removed", &[]), "no statement says that it is history");
    assert!(!gone("orders", &[0]));
}

/// Building beside other work has a cost of its own to know about.
#[test]
fn a_concurrent_build_comes_with_a_note() {
    static NOTED: EngineAnalysisPolicy = EngineAnalysisPolicy {
        foreign_key_words: ForeignKeyWords {
            concurrent_create: Some(|| t!("check.held_cleanup.summary.short")),
            ..ForeignKeyWords::NONE
        },
        ..EngineAnalysisPolicy::default_for(PROFILE.id)
    };
    let noted = |profile: &'static Profile| {
        let mut scan = ScanFixture::of(profile).table("customers", |table| table.rows = Some(1_000_000.0));
        for table in ["a", "b", "c"] {
            scan = scan.table(table, |table| table.rows = Some(9_999.0)).foreign_key(
                table,
                "customer_id",
                "customers",
                |_| {},
            );
        }
        let fixture = scan.admit().with_policies(AnalysisPolicies::new([&NOTED]).unwrap());
        let found = findings_prepared(&fixture, |fixture| {
            let catalog = admitted_catalog(fixture, 10.0);
            run(fixture, &foreign_keys::ForeignKeyCheck::bind(catalog, |_| true, fixture.plans(), fixture.policies()))
        });
        found[0].fix.as_ref().unwrap().summary.contains("Keep transactions short.")
    };
    assert_eq!((noted(&BUILDS_CONCURRENTLY), noted(&WRITES_INDEXES)), (true, false));
}
