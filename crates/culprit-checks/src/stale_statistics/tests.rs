//! Which statements are linked to outdated statistics, and what the engine does about them itself.
use super::*;
use crate::tests::admitted_catalog;
use culprit_check_kit::{
    Check,
    engine_policy::EngineAnalysisPolicy,
    statistics::StatisticsAssessment,
    test_support::{ScanFixture, plan_of, profile::PROFILE, step},
};
use culprit_model::{catalog::IndexStat, finding::Finding, plan::PlanNode};

const STATISTIC: &str = "st_customer";

fn name(text: &str) -> SqlIdent {
    SqlIdent::new(text).unwrap()
}

fn orders(catalog: Option<&str>) -> PlanRelationName {
    PlanRelationName { catalog: catalog.map(name), schema: Some(name("app")), relation: name("orders") }
}

/// A look-up by the primary key of `app.orders`.
fn by_key(kind: NodeKind, seek: &str) -> PlanNode {
    let mut read = step(kind, 1.0);
    read.names.index = Some(name("pk"));
    read.seek_predicate = Some(seek.into());
    read
}

/// `orders` has changed half its rows, and a statement runs on it by this step.
fn scan(read: PlanNode, change_key: impl FnOnce(&mut IndexStat)) -> ScanFixture {
    ScanFixture::healthy()
        .index("orders", "pk", &["id", "day"], |index| {
            index.is_unique = true;
            change_key(index);
        })
        .query("lookup", "SELECT id FROM app.orders WHERE customer_id = 7", |query| {
            query.plan = Some(plan_of(PROFILE.id.clone(), read, "app", "orders"));
            query.last_seen = Some(ScanFixture::TAKEN_AT.into());
        })
}

fn assessed(automatic_updates: bool) -> StatisticsAssessment {
    let changed = StaleStatistics {
        schema: "app".into(),
        table: "orders".into(),
        rows: 1_000.0,
        modifications: 500.0,
        threshold_assumed: false,
        last_updated: None,
        names: vec![STATISTIC.into()],
        each: Vec::new(),
    };
    StatisticsAssessment { automatic_updates, stale: vec![changed] }
}

/// The finding about `orders` when the statement's plan was compiled with this statistic.
fn found(scan: ScanFixture, automatic_updates: bool, statistic: &(PlanRelationName, SqlIdent)) -> Finding {
    let owner = EngineAnalysisPolicy {
        assess_statistics: if automatic_updates { |_| assessed(true) } else { |_| assessed(false) },
        ..EngineAnalysisPolicy::default_for(PROFILE.id)
    };
    let policies = AnalysisPolicies::new([&*Box::leak(Box::new(owner))]).unwrap();
    let fixture = scan.admit().with_policies(policies);
    let catalog = admitted_catalog(&fixture, 10.0);
    let captured = fixture.contributed(BTreeMap::from([(0, vec![(&statistic.0, &statistic.1)])]));
    let check = StaleStatsDiagnosis::bind(catalog, fixture.plans(), fixture.policies(), captured);
    check.run(&fixture.scan()).unwrap().remove(0)
}

/// How many statements are listed with statistics that the engine updates itself.
fn linked(scan: ScanFixture, relation: PlanRelationName, statistic: &str) -> usize {
    found(scan, true, &(relation, name(statistic))).queries.len()
}

/// A name is a link only when the plan says which database, table and statistic it means.
#[test]
fn a_statement_is_linked_to_the_statistic_its_plan_names() {
    let read = || scan(step(NodeKind::Scan, 1.0), |_| {});
    let here = || orders(Some("orders"));
    assert_eq!(linked(read(), here(), STATISTIC), 1);
    assert_eq!(linked(read(), orders(None), STATISTIC), 0, "no database named");
    assert_eq!(linked(read(), orders(Some("archive")), STATISTIC), 0);
    assert_eq!(linked(read(), PlanRelationName { relation: name("items"), ..here() }, STATISTIC), 0);
    assert_eq!(linked(read(), here(), "st_other"), 0);
    let stopped = read().workload(|workload| workload.queries[0].last_seen = Some("2026-10-08T12:00:00Z".into()));
    assert_eq!(linked(stopped, here(), STATISTIC), 0);
}

/// A full unique key finds one row whatever the statistics say.
#[test]
fn a_look_up_by_a_whole_unique_key_needs_no_statistics() {
    const KEY: &str = "id = 7 AND day = 1";
    let counts =
        |read: PlanNode, change: fn(&mut IndexStat)| linked(scan(read, change), orders(Some("orders")), STATISTIC);
    assert_eq!(counts(by_key(NodeKind::Seek, KEY), |_| {}), 0);
    assert_eq!(counts(by_key(NodeKind::Seek, "id = 7"), |_| {}), 1, "half of the key");
    assert_eq!(counts(by_key(NodeKind::Scan, KEY), |_| {}), 1);
    assert_eq!(counts(by_key(NodeKind::Seek, KEY), |index| index.is_unique = false), 1);
    assert_eq!(counts(by_key(NodeKind::Seek, KEY), |index| index.is_disabled = true), 1);
    let unnamed = PlanNode { names: Default::default(), ..by_key(NodeKind::Seek, KEY) };
    assert_eq!(counts(unnamed, |_| {}), 1);

    let mut both = by_key(NodeKind::Seek, KEY);
    let second = PlanNode { id: 2, ..step(NodeKind::Scan, 1.0) };
    both.children =
        vec![PlanNode { names: plan_of(PROFILE.id.clone(), second.clone(), "app", "orders").root.names, ..second }];
    assert_eq!(counts(both, |_| {}), 1, "another step reads the same table");
}

/// The engine will update them itself, so nothing is asked of the reader.
#[test]
fn automatic_updates_leave_only_a_note() {
    let read = |automatic| {
        found(scan(step(NodeKind::Scan, 1.0), |_| {}), automatic, &(orders(Some("orders")), name(STATISTIC)))
    };
    let (automatic, manual) = (read(true), read(false));
    assert_eq!(automatic.actionability, Actionability::Information);
    assert_eq!(manual.actionability, Actionability::OptionalImprovement);
    assert_eq!((automatic.severity, automatic.queries.len()), (Severity::Low, 1));
    assert_eq!(manual.queries.len(), 0);
    assert_eq!((automatic.caveats.len(), manual.caveats.len()), (1, 0));
}

/// The tables that changed the most for their size come first, and only eight of them.
#[test]
fn the_most_changed_tables_are_kept() {
    let table = |changed: f64| StaleStatistics {
        schema: "app".into(),
        table: format!("t{changed}"),
        rows: 100.0,
        modifications: changed,
        threshold_assumed: false,
        last_updated: None,
        names: Vec::new(),
        each: Vec::new(),
    };
    let kept: Vec<_> = highest_change_ratios((1..=9).map(|at| table(f64::from(at))).collect()).collect();
    assert_eq!((kept.len(), kept[0].table.as_str(), kept[7].table.as_str()), (8, "t9", "t2"));
}
