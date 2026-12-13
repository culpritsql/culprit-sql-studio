use std::sync::Arc;

use culprit_core::SnapshotDraft as Snapshot;
use culprit_model::{AuthKind, plan::PlanKind};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::{NewConnection, Workspace, reports};
use serde_json::{Value, json};

use super::{execute, home};

struct Case {
    name: &'static str,
    plan: Plan,
    operator: u32,
    time_share: Option<f64>,
}

fn parse_fixture(native: &str) -> Plan {
    let roster = culprit_portable_roster::builtin_roster();
    culprit_workspace::plan_io::read(native, &roster).unwrap()
}
fn pg_plan(root: Value) -> Plan {
    parse_fixture(&json!([{ "Plan": root, "Execution Time": 100 }]).to_string())
}

fn pg_sort(cost: i32, scan_cost: i32, scan_ms: i32) -> Plan {
    pg_plan(json!({
        "Node Type": "Sort", "Total Cost": cost, "Plan Rows": 10000, "Plan Width": 8,
        "Actual Rows": 10000, "Actual Loops": 1, "Actual Total Time": 100, "Sort Key": ["amount"],
        "Plans": [{
            "Node Type": "Seq Scan", "Relation Name": "review_rows", "Alias": "review_rows",
            "Total Cost": scan_cost, "Plan Rows": 10000, "Plan Width": 8,
            "Actual Rows": 10000, "Actual Loops": 1, "Actual Total Time": scan_ms
        }]
    }))
}

fn gather_with_untimed_scan() -> Plan {
    pg_plan(json!({
        "Node Type": "Gather", "Total Cost": 1000, "Plan Rows": 10000, "Plan Width": 8,
        "Actual Rows": 10000, "Actual Loops": 1, "Actual Total Time": 100, "Workers Planned": 2, "Workers Launched": 2,
        "Plans": [{
            "Node Type": "Sort", "Total Cost": 850, "Plan Rows": 10000, "Plan Width": 8,
            "Actual Rows": 10000, "Actual Loops": 1, "Actual Total Time": 0, "Sort Key": ["amount"],
            "Plans": [{
                "Node Type": "Seq Scan", "Relation Name": "review_rows", "Alias": "review_rows",
                "Total Cost": 800, "Plan Rows": 10000, "Plan Width": 8, "Actual Rows": 0, "Actual Loops": 0
            }]
        }]
    }))
}

fn cases() -> Vec<Case> {
    let capture = parse_fixture;
    let grant = capture(include_str!("../../../culprit-workspace/tests/insights/mssql-grant.sqlplan"));
    let parallel = capture(include_str!("../../../culprit-workspace/tests/insights/mssql-parallel.sqlplan"));
    let spill = capture(include_str!("../../../culprit-workspace/tests/insights/mssql-sort-spill.sqlplan"));
    let disagree = pg_sort(400, 100, 75);
    let mut half_timed = disagree.portable().clone();
    half_timed.root.act_time_ms = None;
    let mut untimed = half_timed.clone();
    untimed.root.children[0].act_time_ms = None;
    let mut estimated = untimed.clone();
    estimated.kind = PlanKind::Estimated;
    let mut below_half = half_timed.clone();
    let mut second_scan = untimed.root.children[0].clone();
    second_scan.id += 20;
    second_scan.self_cost = 10.0;
    below_half.root.children.push(second_scan);
    let mut single = pg_sort(400, 300, 60).portable().clone();
    single.root = single.root.children.remove(0);
    single.total_cost = single.root.subtree_cost;

    [
        ("captured grant", grant, 2, Some(18.0 / 39.0)),
        ("estimated and measured winners differ", disagree, 1, Some(0.75)),
        ("parallel SQL Server capture", parallel, 4, Some(66.0 / 208.0)),
        ("spill capture with stable winner", spill, 2, Some(383.0 / 409.0)),
        ("stable PostgreSQL winner", pg_sort(400, 300, 60), 1, Some(0.6)),
        ("equal cost and time", pg_sort(400, 200, 50), 1, Some(0.5)),
        ("estimated", Plan::new(estimated).unwrap(), 0, None),
        ("actual without timing", Plan::new(untimed).unwrap(), 0, None),
        ("half timed", Plan::new(half_timed).unwrap(), 1, Some(1.0)),
        ("less than half timed", Plan::new(below_half).unwrap(), 0, None),
        ("exchange owns all measured time", gather_with_untimed_scan(), 1, Some(0.0)),
        ("one timed operator", Plan::new(single).unwrap(), 1, Some(1.0)),
    ]
    .into_iter()
    .map(|(name, plan, operator, time_share)| Case { name, plan, operator, time_share })
    .collect()
}

#[tokio::test]
async fn cli_mcp_and_viewer_select_the_same_plan_operator() {
    let h = home("plan-parity");
    let ws = Arc::new(Workspace::open_in(h.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster())));
    for (name, input, engine) in [
        ("mssql-demo", "Server=localhost,14333;Database=culprit_demo", culprit_portable_roster::engine_ids::MSSQL),
        ("pg-demo", "postgres://localhost:55432/demo", culprit_portable_roster::engine_ids::POSTGRES),
    ] {
        ws.connections()
            .add(NewConnection {
                name: name.into(),
                input: input.into(),
                engine: Some(engine),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
    }
    let server = culprit_mcp::CulpritMcp::new(ws.clone(), Default::default());
    for Case { name, plan, operator, time_share } in cases() {
        let roster = ws.roster();
        let admitted = culprit_core::engines::PlanView::resolve(&plan, roster).unwrap();
        let view = culprit_core::analysis::plan_presentation::plan_view_resolved(admitted).unwrap();
        let selected = if view.timed_total_ms.is_some() { view.hottest_time } else { view.hottest_cost };
        assert_eq!(selected, Some(operator), "{name}");
        let node = plan.nodes().into_iter().find(|node| node.id == operator).unwrap();
        let cost_share =
            culprit_core::analysis::plan_presentation::PlanInput::from_view(admitted).step_share(node).unwrap();
        // Both public projections word the admitted operator kind.
        let op = node.kind.public_operator();
        let mut label = op.to_owned();
        if let Some(object) = &node.object {
            label.push(' ');
            label.push_str(object);
        }
        if let Some(index) = &node.index {
            label.push_str(&format!(" ({index})"));
        }
        let source = if plan.engine == culprit_portable_roster::engine_ids::MSSQL {
            include_str!("../../../../fixtures/mssql-demo.json")
        } else {
            include_str!("../../../../fixtures/postgres-demo.json")
        };
        let mut snapshot: Snapshot = serde_json::from_str(source).unwrap();
        let connection = snapshot.connection.clone();
        let queries = &mut snapshot.workload.as_mut().unwrap().queries;
        queries.truncate(1);
        queries[0].plan = Some(plan);
        let query_id = queries[0].id.clone();
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&snapshot.server.engine).unwrap();
        let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, engine).unwrap();
        reports::save_for_connection(&ws, &connection, &report).unwrap();

        let args = json!({ "connection": connection, "query_id": query_id });
        let result = server.handle("test-agent", "query", args.as_object().unwrap().clone()).await;
        let mcp: Value = serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
        assert_ne!(result.is_error, Some(true), "{name}: {mcp}");
        let captured = &mcp["query"]["captured_plan"];
        assert_eq!(captured["hottest"], label, "{name}: {captured}");
        assert_eq!(captured["hottest_cost_pct"], (time_share.unwrap_or(cost_share) * 1000.0).round() / 10.0, "{name}");

        let output = execute(&h, &["--format", "json", "top", &connection], None);
        assert!(output.status.success(), "{name}: {}", String::from_utf8_lossy(&output.stderr));
        let cli: Value = serde_json::from_slice(&output.stdout).unwrap();
        let hottest = &cli["queries"][0]["hottest_operator"];
        assert_eq!(hottest["op"], op, "{name}");
        assert!((hottest["cost_share"].as_f64().unwrap() - cost_share).abs() < 1e-12, "{name}: {hottest}");
        assert_eq!(hottest.get("time_share").and_then(Value::as_f64), time_share, "{name}: {hottest}");
    }
}

#[test]
fn cli_plan_text_labels_the_measured_winner_and_share() {
    let h = home("measured-operator-text");
    let captured = super::repo().join("crates/culprit-workspace/tests/insights/mssql-grant.sqlplan");
    let output = execute(&h, &["--format", "text", "plan", "show", captured.to_str().unwrap()], None);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Most operator time: Sort · 18 ms (46% of timed operators)"), "{text}");
}
