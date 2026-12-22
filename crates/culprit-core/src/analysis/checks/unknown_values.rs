//! A value the scan doesn't have never clears a problem, and never makes one look worse.
use crate::{Report, SnapshotDraft as Snapshot};
use culprit_model::{
    Severity,
    check_evidence::{CheckAssessment, CheckStatus},
};

const MYSQL: &str = include_str!("../../../../../fixtures/mysql-demo.report.json");
const POSTGRES: &str = include_str!("../../../../../fixtures/pg-demo.report.json");
const YUGABYTE: &str = include_str!("../../../../../fixtures/yugabyte-demo.report.json");

fn demo(report: &str) -> Snapshot {
    serde_json::from_value(serde_json::from_str::<serde_json::Value>(report).unwrap()["snapshot"].take()).unwrap()
}

fn analyze(snapshot: Snapshot) -> Report {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
}

fn status(report: &Report, check: &str) -> CheckStatus {
    CheckAssessment::unique(&report.assessments, check).unwrap().status
}

fn forget_table_sizes(snapshot: &mut Snapshot) {
    for table in &mut snapshot.tables {
        table.rows = None;
    }
    for plan in snapshot.workload.iter_mut().flat_map(|w| &mut w.queries).filter_map(|q| q.plan.as_mut()) {
        crate::analysis::plan_fixture::edit(plan, |plan| forget_scan_sizes(&mut plan.root));
    }
}

fn forget_scan_sizes(node: &mut culprit_model::plan::PlanNode) {
    node.table_rows = None;
    node.children.iter_mut().for_each(forget_scan_sizes);
}

fn forget_rows_handled(snapshot: &mut Snapshot) {
    for query in &mut snapshot.workload.as_mut().unwrap().queries {
        query.rows = None;
        query.rows_affected = None;
    }
}

/// Each demo reports the problem. Losing one value the check needs may hide it, but never prove it gone.
#[test]
fn a_problem_that_can_no_longer_be_measured_is_not_assessed_as_absent() {
    type Forget = fn(&mut Snapshot);
    let cases: [(&str, &str, &str, Forget); 8] = [
        ("chatty-query", "period", MYSQL, |s| s.workload.as_mut().unwrap().window_hours = None),
        ("chatty-query", "rows a run handles", MYSQL, forget_rows_handled),
        ("unindexed-fk", "table sizes", POSTGRES, forget_table_sizes),
        ("unindexed-fk", "table sizes", YUGABYTE, forget_table_sizes),
        ("filtered-scan", "table sizes", POSTGRES, forget_table_sizes),
        ("filtered-scan", "table sizes", YUGABYTE, forget_table_sizes),
        ("scan-heavy", "period", MYSQL, |s| s.pressure.as_mut().unwrap().uptime_hours = None),
        ("scan-heavy", "under an hour of counters", MYSQL, |s| s.pressure.as_mut().unwrap().uptime_hours = Some(0.5)),
    ];
    let mut cleared = Vec::new();
    for (check, value, report, forget) in cases {
        let mut snapshot = demo(report);
        if check == "filtered-scan" {
            // A statement without a plan already keeps the check from saying it assessed everything.
            snapshot.workload.as_mut().unwrap().queries.retain(|query| query.plan.is_some());
        }
        assert_eq!(status(&analyze(snapshot.clone()), check), CheckStatus::Findings, "{check}: {value}");
        forget(&mut snapshot);
        if status(&analyze(snapshot), check) == CheckStatus::Assessed {
            cleared.push((check, value));
        }
    }
    assert_eq!(cleared, []);
}

/// An engine that never sizes some tables keeps its answer wherever the size can't change it.
#[test]
fn an_unknown_size_only_withholds_what_depends_on_it() {
    // InnoDB indexes every foreign key, whatever its table holds.
    let mut mysql = demo(MYSQL);
    forget_table_sizes(&mut mysql);
    assert_eq!(status(&analyze(mysql), "unindexed-fk"), CheckStatus::Assessed);

    // PostgreSQL never counts a partitioned table's rows. Its partitions are judged through it.
    let mut partitioned = demo(POSTGRES);
    partitioned.foreign_keys.retain(|key| key.table == "order_items" && key.columns == ["order_id"]);
    let table = partitioned.tables.iter_mut().find(|table| table.name == "order_items").unwrap();
    table.rows = None;
    assert_eq!(status(&analyze(partitioned.clone()), "unindexed-fk"), CheckStatus::InsufficientEvidence);
    let mut index = partitioned.indexes.iter().find(|index| index.table == "order_items").unwrap().clone();
    index.name = "order_items_order_id".into();
    index.columns = vec!["order_id".into()];
    index.filter = None;
    index.is_disabled = false;
    partitioned.indexes.push(index);
    assert_eq!(status(&analyze(partitioned.clone()), "unindexed-fk"), CheckStatus::Assessed);
    partitioned.indexes.pop();
    partitioned.tables.iter_mut().find(|table| table.name == "order_items").unwrap().partition_of =
        Some("public.all_items".into());
    assert_eq!(status(&analyze(partitioned), "unindexed-fk"), CheckStatus::Assessed);

    // Each statement keeps its own answer: only the ones that filter the unsized table lose it.
    let (orders, items) = ("5308963031944094559", "-3722457391793582113");
    let mut plans = demo(POSTGRES);
    let assessed = |snapshot: &Snapshot| {
        let report = analyze(snapshot.clone());
        CheckAssessment::unique(&report.assessments, "filtered-scan").unwrap().assessed_queries.clone()
    };
    let before = assessed(&plans);
    assert!([orders, items].iter().all(|id| before.iter().any(|assessed| assessed == id)), "{before:?}");
    plans.tables.iter_mut().find(|table| table.name == "order_items").unwrap().rows = None;
    for plan in plans.workload.iter_mut().flat_map(|w| &mut w.queries).filter_map(|q| q.plan.as_mut()) {
        crate::analysis::plan_fixture::edit(plan, |plan| forget_scan_sizes(&mut plan.root));
    }
    let after = assessed(&plans);
    assert_eq!(before.into_iter().filter(|id| !after.contains(id)).collect::<Vec<_>>(), [items]);
}

/// Only deletes that were counted make a cascading key urgent.
#[test]
fn a_cascading_key_is_not_graded_higher_because_its_parents_deletes_are_unknown() {
    let graded = |deletes: Option<f64>, hours: Option<f64>| {
        let mut snapshot = demo(POSTGRES);
        snapshot.pressure.as_mut().unwrap().uptime_hours = hours;
        snapshot.workload.as_mut().unwrap().queries.clear();
        for key in &mut snapshot.foreign_keys {
            key.delete_rule = Some("CASCADE".into());
        }
        for table in &mut snapshot.tables {
            table.rows = Some(500_000.0);
            table.updates = Some(0.0);
            table.deletes = deletes;
        }
        let report = analyze(snapshot);
        let key = report.findings.iter().find(|f| f.id == "unindexed-fk:public.order_items(order_id)");
        key.expect("the key is reported whatever is known of its parent").severity
    };
    let month = Some(24.0 * 30.0);
    assert_eq!(graded(Some(5_000.0), month), Severity::Medium);
    assert_eq!(graded(Some(0.0), month), Severity::Low);
    assert_eq!(
        [graded(None, month), graded(None, None), graded(Some(0.0), None)],
        [Severity::Low; 3],
        "deletes unknown, nothing known, no period"
    );
}
