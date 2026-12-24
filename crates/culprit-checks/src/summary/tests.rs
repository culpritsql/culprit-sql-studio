//! What the first lines of a report count, and which statements they speak for.
use super::*;
use crate::refine::test_support::{Snapshot, finding, snapshot, subject};
use culprit_check_kit::test_support::{ScanFixture, plan_of, profile::PROFILE, step};
use culprit_model::{
    Severity, SqlIdent, UtcInstant,
    finding::{Actionability, Category, QueryRef, SubjectKind},
    plan::{NoNativePlanFacts, NodeKind},
    workload::{Timeline, TimelineSource},
};

const FIRST: &str = "orders-by-state";

fn about(key: &str, queries: &[&str]) -> Finding {
    let mut found = finding("a-check", key, Category::Queries, subject(SubjectKind::Table, key));
    found.actionability = Actionability::NeedsAttention;
    found.queries = queries.iter().map(|id| QueryRef { id: (*id).into(), plan_node: None, note: None }).collect();
    found
}

fn over(mut found: Finding, last_seen: Option<&str>) -> Finding {
    (found.inactive, found.last_seen) = (true, last_seen.map(|at| UtcInstant::parse(at).unwrap()));
    found
}

fn context(mut found: Finding) -> Finding {
    found.actionability = Actionability::Information;
    found
}

fn counted<'a>(scan: &Snapshot, findings: &'a [Finding]) -> FindingSummary<'a, culprit_model::finding::FindingFacts> {
    FindingSummary::of(scan.workload.as_ref(), findings)
}

/// `statement`'s part of the workload's time, with nothing else changed.
fn weighing(share: f64) -> Snapshot {
    let mut scan = snapshot();
    let workload = scan.workload.as_mut().unwrap();
    workload.total_time_ms = 1_000_000.0;
    workload.queries[0].total_time_ms = share * 1_000_000.0;
    scan
}

fn headline(scan: &Snapshot, findings: &[Finding]) -> (String, Option<String>) {
    let summary = summarize(
        SummaryInput {
            workload: scan.workload.as_ref(),
            workload_assessment: None,
            options: None,
            profile: &PROFILE,
            interval_window_key: None,
            no_workload: None,
            no_workload_capability: None,
            no_workload_message: None,
            index_notes: Vec::new(),
            index_counting: String::new(),
            foreign_key_indexes: Vec::new(),
            storage: None,
            new_plans: Vec::new(),
            table_ddls: Vec::new(),
            index_usage: Vec::new(),
        },
        findings,
    );
    (summary.headline, summary.takeaway)
}

#[test]
fn what_is_over_or_informational_is_no_opportunity() {
    let findings = [
        about("one", &[FIRST]),
        about("two", &[]),
        about("three", &[]),
        about("four", &[]),
        context(about("five", &[])),
        over(about("six", &[FIRST, "orders-by-day"]), None),
        over(about("seven", &[FIRST]), None),
        over(about("eight", &[]), None),
    ];
    let summary = counted(&snapshot(), &findings);
    assert_eq!((summary.opportunities, summary.context, summary.top.len()), (4, 1, 3));
    let stopped = &summary.stopped;
    assert_eq!((stopped.count, stopped.statements, stopped.unnamed), (3, 2, 1), "a statement counts once");
}

/// "Before the first scan" is said only when that holds for everything that stopped.
#[test]
fn statements_stopped_before_the_first_scan_only_when_all_did() {
    const FIRST_SCAN: &str = "2026-10-10T12:00:00Z";
    let by_first = |scan: &Snapshot, findings: &[Finding]| counted(scan, findings).stopped.by_first_scan;
    let stopped = |last_seen| over(about("one", &[FIRST]), last_seen);
    let mut scan = snapshot();
    let workload = scan.workload.as_mut().unwrap();
    workload.windowed = false;
    workload.timeline = Some(Timeline {
        source: TimelineSource::Scans,
        starts: vec![FIRST_SCAN.into()],
        end: ScanFixture::TAKEN_AT.into(),
        time_ms: vec![Some(1.0)],
        executions: vec![Some(1.0)],
        unknown: None,
    });
    assert!(by_first(&scan, &[stopped(Some(FIRST_SCAN))]));
    assert!(!by_first(&scan, &[stopped(Some(FIRST_SCAN)), stopped(Some("2026-10-10T18:00:00Z"))]));
    assert!(!by_first(&scan, &[stopped(Some(FIRST_SCAN)), stopped(None)]));
    assert!(by_first(&scan, &[]));
    scan.workload = None;
    assert!(!by_first(&scan, &[]), "there was no history to look through");
}

/// Under a twentieth of the time, the headline doesn't say how much the top findings hold.
#[test]
fn a_headline_says_a_share_from_five_percent() {
    let (small, _) = headline(&weighing(0.049), &[about("one", &[FIRST])]);
    let (large, takeaway) = headline(&weighing(0.05), &[about("one", &[FIRST])]);
    assert!(large.starts_with(&small) && large.len() > small.len(), "{small} / {large}");
    assert!(large.ends_with(takeaway.unwrap().as_str()));
}

#[test]
fn a_headline_without_findings_says_what_was_examined() {
    let mut scan = snapshot();
    let (examined, takeaway) = headline(&scan, &[]);
    assert_eq!(takeaway.as_deref(), Some(examined.as_str()));
    scan.workload = None;
    let (unexamined, _) = headline(&scan, &[]);
    assert_ne!(examined, unexamined);
    // One finding is all there is to say about it.
    assert_eq!(headline(&scan, &[about("one", &[])]).1, None);
}

#[test]
fn a_scripts_findings_are_counted_by_kind_and_severity() {
    let graded = |key: &str, category, severity| {
        let mut found = about(key, &[]);
        (found.category, found.severity) = (category, severity);
        found
    };
    let findings = [
        graded("one", Category::Queries, Severity::High),
        graded("two", Category::Indexes, Severity::Low),
        graded("three", Category::Queries, Severity::High),
        context(graded("four", Category::Maintenance, Severity::Medium)),
    ];
    let summary = summarize_lint(&findings, || "none".into(), |found| format!("{found} found"));
    assert_eq!((summary.opportunities, summary.headline.as_str()), (3, "4 found"));
    let kinds: Vec<_> = summary.by_category.iter().map(|row| (row.category, row.count)).collect();
    assert_eq!(kinds, [(Category::Indexes, 1), (Category::Queries, 2)]);
    let grades: Vec<_> = summary.by_severity.iter().map(|row| (row.severity, row.count)).collect();
    assert_eq!(grades, [(Severity::High, 2), (Severity::Low, 1)]);
    assert_eq!(summarize_lint(&[] as &[Finding], || "none".into(), |_| unreachable!()).headline, "none");
}

/// The costliest statement names an index first, and an identity that two statements share names none.
#[test]
fn an_index_lists_the_statements_whose_plans_read_it() {
    let seeks = |op: &str, engine: &culprit_model::EngineId| {
        let mut node = step(NodeKind::Seek, 1.0);
        node.op = op.into();
        node.names.index = Some(SqlIdent::new("orders_by_state").unwrap());
        node.index = Some("orders_by_state".into());
        plan_of(engine.clone(), node, "app", "orders")
    };
    let used = |ids: [&str; 2], other: bool| {
        let mut scan = ScanFixture::healthy().index("orders", "orders_by_state", &["state"], |_| ());
        for (at, id) in ids.into_iter().enumerate() {
            scan = scan.query(id, "SELECT id FROM app.orders WHERE state = 7", |query| {
                query.total_time_ms = 1_000.0 * (at + 1) as f64;
                query.plan = Some(seeks("Index Seek", PROFILE.id));
            });
        }
        let scan = scan.admit();
        let mut queries = scan.native_queries::<NoNativePlanFacts>();
        if other {
            queries[1].plan = None;
        }
        let owner = EngineAccess::admitted(scan.engine());
        let uses = index_usage(owner, "orders", scan.base().fields().indexes.iter(), &queries);
        uses.into_iter().map(|used| format!("{} {} {:?}", used.query_id, used.index, used.ops)).collect::<Vec<_>>()
    };
    let row = |id: &str| format!("{id} orders_by_state [\"Index Seek\"]");
    assert_eq!(used(["q1", "q2"], false), [row("q2"), row("q1")]);
    assert_eq!(used(["q1", "q2"], true), [row("q1")]);
    assert_eq!(used(["q1", "q1"], false), [""; 0]);
}
