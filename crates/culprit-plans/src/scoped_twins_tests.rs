use culprit_core::{
    Engine, NodeKind, PlanInsight, QueryStat, ResolvedSnapshot, Snapshot, builtin_roster, engines::PlanView,
    plan::InsightArea,
};
use serde::Serialize;

use crate::{
    export,
    insights::{self, PlanInput, PlanRunContext},
    view::{self, StepShare},
};

const MSSQL: &str = include_str!("../../../fixtures/mssql-demo.json");
const POSTGRES: &str = include_str!("../../../fixtures/postgres-demo.json");

fn demos() -> [Snapshot; 6] {
    let mut demos: [Snapshot; 6] = [
        MSSQL,
        POSTGRES,
        include_str!("../../../fixtures/yugabyte-demo.json"),
        include_str!("../../../fixtures/mysql-demo.json"),
        include_str!("../../../fixtures/sqlite-demo.json"),
        include_str!("../../../fixtures/clickhouse-demo.json"),
    ]
    .map(|wire| serde_json::from_str(wire).unwrap());
    // ClickHouse's demo workload has no captured plan. Use the existing ClickHouse Plans demo there.
    let samples: serde_json::Value = serde_json::from_str(include_str!("../../../fixtures/plan-samples.json")).unwrap();
    let clickhouse = samples
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|group| group["plans"].as_array().unwrap())
        .find(|plan| plan["engine"] == "clickhouse")
        .unwrap();
    demos[5].workload.as_mut().unwrap().queries[0].plan = Some(serde_json::from_value(clickhouse.clone()).unwrap());
    demos
}

fn same_bytes(scoped: impl Serialize, legacy: impl Serialize, api: &str, engine: Engine) {
    assert_eq!(serde_json::to_vec(&scoped).unwrap(), serde_json::to_vec(&legacy).unwrap(), "{api}: {engine}");
}

fn run_values(runs: &PlanRunContext) -> impl Serialize {
    (
        runs.reads_per_execution,
        runs.rows_handled_per_execution,
        runs.times.as_ref().map(|t| (t.mean_time_ms, t.executions, t.total_time_ms, t.max_time_ms)),
        runs.writes_rows,
        runs.read_unit,
    )
}

fn hottest(found: Option<(&culprit_core::PlanNode, StepShare)>) -> Option<(u32, f64, Option<f64>)> {
    found.map(|(node, share)| {
        let own = match share {
            StepShare::EstimatedCost(_) => None,
            StepShare::MeasuredTime { own_ms, .. } => Some(own_ms),
        };
        (node.id, share.fraction(), own)
    })
}

fn compare_presentation(view: PlanView<'_>, query: &QueryStat) {
    let plan = view.wire();
    let input = PlanInput::Resolved(view);
    let engine = view.id();
    let runs = PlanRunContext::for_input(input, query);
    let raw_runs = PlanRunContext::from_query(plan, query);
    same_bytes(run_values(&runs), run_values(&raw_runs), "run context", engine);
    same_bytes(
        export::shares_note_in(input, Some(&runs)),
        export::shares_note(plan, Some(query)),
        "share note",
        engine,
    );
    same_bytes(
        export::shares_note_in(input, None),
        export::shares_note_standalone(plan),
        "standalone share note",
        engine,
    );
    for node in plan.nodes() {
        same_bytes(
            export::no_share_reason_in(input, node, Some(&runs)),
            export::no_share_reason(plan, node, Some(query)),
            "missing share",
            engine,
        );
        same_bytes(
            export::finding_no_share_reason_in(input, node, Some(&runs)),
            export::finding_no_share_reason(plan, node, Some(query)),
            "finding missing share",
            engine,
        );
    }

    let insight = PlanInsight {
        rule: "demo-operator".into(),
        area: InsightArea::Query,
        severity: culprit_core::Severity::Low,
        impact: 0.6,
        fixed_weight: false,
        nodes: vec![plan.root.id],
        title: String::new(),
        detail: String::new(),
        fix: String::new(),
        fix_sql: None,
        verify: String::new(),
        index_hint: None,
        scan_context: None,
    };
    same_bytes(insights::stated_share_in(input, &insight), insights::stated_share(plan, &insight), "impact", engine);
    same_bytes(hottest(view::hottest_step_in(view)), hottest(view::hottest_step(plan)), "hottest step", engine);
    same_bytes(view::plan_type_schema_in(view), view::plan_type_schema(plan), "type schema", engine);
    same_bytes(view::plan_view_resolved(view), view::plan_view_standalone(plan), "standalone view", engine);
    let mut raw = plan.clone();
    view::present_progress_plan(&mut raw);
    same_bytes(Some(view::present_progress_plan_in(view)), raw.view, "progress", engine);
}

#[test]
fn scoped_presentation_twins_preserve_demo_plan_output() {
    let roster = builtin_roster();
    for snapshot in demos() {
        let mut count = 0;
        for query in snapshot.queries() {
            if let Some(plan) = &query.plan {
                compare_presentation(PlanView::resolve(plan, &roster).unwrap(), query);
                count += 1;
            }
        }
        assert!(count > 0, "missing demo plans for {}", snapshot.server.engine);
    }
}

#[test]
fn scoped_type_schema_twin_renderers_keep_the_recorded_refusal_wording() {
    use culprit_core::telemetry::{MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus};
    let snapshot: Snapshot = serde_json::from_str(MSSQL).unwrap();
    let mut plan = snapshot.queries().iter().find_map(|query| query.plan.clone()).unwrap();
    plan.facts_mut().current_type_schema = Some(Box::new(MssqlCurrentTypeSchema::unavailable(
        "2026-11-19T12:00:00Z".into(),
        MssqlCurrentTypeSchemaStatus::Restricted,
    )));
    let roster = builtin_roster();
    let words = view::plan_type_schema_in(PlanView::resolve(&plan, &roster).unwrap()).unwrap();
    assert_eq!(words.summary, culprit_core::t!("view.plan_type_schema.restricted"));
    same_bytes(Some(words), view::plan_type_schema(&plan), "recorded type schema", plan.engine);
}

#[test]
fn scoped_catalog_twins_preserve_demo_plan_output() {
    let roster = builtin_roster();
    for snapshot in demos() {
        let admitted = ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let mut legacy_workload = snapshot.clone();
        insights::mark_snapshot(&mut legacy_workload);
        let mut legacy_keys = snapshot.clone();
        insights::mark_snapshot_keys(&mut legacy_keys);
        let plans: Vec<_> = snapshot
            .queries()
            .iter()
            .enumerate()
            .filter_map(|(index, query)| {
                let view = PlanView::resolve(query.plan.as_ref()?, &roster).unwrap();
                Some((index, query, view))
            })
            .collect();
        let scoped_workload =
            insights::mark_snapshot_in(admitted, plans.iter().map(|(_, query, view)| (*view, *query)));
        let scoped_keys = insights::mark_snapshot_keys_in(admitted, plans.iter().map(|(_, _, view)| *view));
        assert_eq!(scoped_workload.len(), plans.len());
        assert_eq!(scoped_keys.len(), plans.len());
        for ((index, query, view), (workload, keys)) in
            plans.into_iter().zip(scoped_workload.into_iter().zip(scoped_keys))
        {
            let plan = view.wire();
            let mut legacy = plan.clone();
            insights::mark_plan(&mut legacy, &snapshot);
            same_bytes(insights::mark_plan_in(view, admitted), legacy, "independent plan catalog", plan.engine);
            same_bytes(
                workload,
                legacy_workload.queries()[index].plan.as_ref().unwrap(),
                "workload plan catalog",
                plan.engine,
            );
            same_bytes(keys, legacy_keys.queries()[index].plan.as_ref().unwrap(), "plan keys", plan.engine);
            let mut legacy = plan.clone();
            let mut scoped = plan.clone();
            insights::mark_query(&mut legacy, &query.text);
            insights::mark_query_in(&mut scoped, &query.text, view.policy()).unwrap();
            same_bytes(scoped, legacy, "query mark", plan.engine);
        }
    }
}

#[test]
fn mixed_owner_catalog_uses_the_snapshot_and_the_plans_own_native_policy() {
    let snapshot: Snapshot = serde_json::from_str(POSTGRES).unwrap();
    let mssql: Snapshot = serde_json::from_str(MSSQL).unwrap();
    let mut plan = mssql.queries().iter().find_map(|q| q.plan.clone()).unwrap();
    plan.root.kind = NodeKind::Scan;
    plan.root.object = Some("public.orders".into());
    plan.root.index = Some("orders_pkey".into());
    plan.statement = Some("UPDATE STATISTICS public.orders".into());
    let roster = builtin_roster();
    let admitted = ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let view = PlanView::resolve(&plan, &roster).unwrap();
    assert_eq!(admitted.engine().id(), Engine::Postgres);
    assert_eq!(view.id(), Engine::Mssql);

    let scoped = insights::mark_plan_in(view, admitted);
    assert_eq!(scoped.engine, Engine::Mssql);
    assert_eq!(scoped.facts().statistics_maintenance.as_deref(), Some("UPDATE STATISTICS"));
    let indexes = scoped.root.facts().table_indexes.as_ref().unwrap();
    assert!(indexes.iter().any(|index| index.name == "orders_status_idx"), "PostgreSQL catalog index");
    let mut legacy = plan.clone();
    insights::mark_plan(&mut legacy, &snapshot);
    same_bytes(scoped, legacy, "mixed-owner catalog", plan.engine);

    let foreign_policy = admitted.engine().plan_policy();
    let before = serde_json::to_vec(&plan).unwrap();
    assert!(insights::mark_query_in(&mut plan, "SELECT * FROM orders", foreign_policy).is_err());
    assert_eq!(serde_json::to_vec(&plan).unwrap(), before);
}
