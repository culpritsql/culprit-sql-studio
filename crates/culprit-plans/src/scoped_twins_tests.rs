use culprit_core::{
    Engine, NodeKind, Plan, PlanInsight, PlanKind, QueryStat, ResolvedSnapshot, Roster, Snapshot, builtin_roster,
    engines::PlanView, plan::InsightArea,
};
use serde::Serialize;

use crate::{
    export,
    insights::{self, PlanRunContext},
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

fn unrelated_insight(node_id: u32) -> PlanInsight {
    PlanInsight {
        rule: "external-sample".into(),
        area: InsightArea::Query,
        severity: culprit_core::Severity::Low,
        impact: 0.6,
        fixed_weight: false,
        nodes: vec![node_id],
        title: String::new(),
        detail: String::new(),
        fix: String::new(),
        fix_sql: None,
        verify: String::new(),
        index_hint: None,
        scan_context: None,
    }
}

fn compare_presentation(view: PlanView<'_>, snapshot: ResolvedSnapshot<'_>, query: &QueryStat) {
    let plan = view.wire();
    let engine = view.id();
    let runs = insights::WorkloadPlan::open(view, snapshot, query).unwrap();
    let raw_runs = PlanRunContext::from_query(plan, query);
    same_bytes(run_values(runs.context()), run_values(&raw_runs), "run context", engine);
    same_bytes(export::shares_note_in(view, Some(&runs)), export::shares_note(plan, Some(query)), "share note", engine);
    same_bytes(
        export::shares_note_in(view, None),
        export::shares_note_standalone(plan),
        "standalone share note",
        engine,
    );
    for node in plan.nodes() {
        same_bytes(
            export::no_share_reason_in(view, node, Some(&runs)),
            export::no_share_reason(plan, node, Some(query)),
            "missing share",
            engine,
        );
        same_bytes(
            export::finding_no_share_reason_in(view, node, Some(&runs)),
            export::finding_no_share_reason(plan, node, Some(query)),
            "finding missing share",
            engine,
        );
    }

    let insights = insights::insight_set_in(view);
    for insight in &insights.insights().items {
        same_bytes(insights.stated_share(insight), crate::insights::stated_share(plan, insight), "impact", engine);
    }
    same_bytes(hottest(view::hottest_step_in(view)), hottest(view::hottest_step(plan)), "hottest step", engine);
    same_bytes(view::plan_type_schema_in(view), view::plan_type_schema(plan), "type schema", engine);
    same_bytes(view::plan_view_resolved(view), view::plan_view_standalone(plan), "standalone view", engine);
    let mut raw = plan.clone();
    view::present_progress_plan(&mut raw);
    same_bytes(Some(view::present_progress_plan_in(view)), raw.view, "progress", engine);
    let marks = Default::default();
    assert_eq!(
        export::svg::diagram_in(view, &marks, Some(plan.root.id), "Plan", "plan"),
        export::svg::diagram(plan, &marks, Some(plan.root.id), "Plan", "plan"),
        "diagram: {engine}"
    );
    same_bytes(crate::redact_plan_in(view), crate::redact_plan(plan), "redacted plan", engine);
    assert_eq!(insights::retained_parameter_mechanism_in(view), insights::retained_parameter_mechanism(plan));
    let statistics = |s: insights::StaleIndexStatistics| (s.table, s.columns, s.indexes, s.table_rows);
    same_bytes(
        insights::stale_index_statistics_in(view).map(statistics),
        insights::stale_index_statistics(plan).map(statistics),
        "index statistics",
        engine,
    );
}

#[test]
fn admitted_comparisons_preserve_saved_words_for_same_and_mixed_owners() {
    let roster = builtin_roster();
    let demos = demos();
    let first = |snapshot: &Snapshot| snapshot.queries().iter().find_map(|query| query.plan.clone()).unwrap();
    let other = first(&demos[1]);
    let context = crate::CompareContext::default();
    for snapshot in &demos {
        let plan = first(snapshot);
        for counterpart in [&plan, &other] {
            let a = PlanView::resolve(&plan, &roster).unwrap();
            let b = PlanView::resolve(counterpart, &roster).unwrap();
            same_bytes(
                crate::compare_plans_in(a, "A", b, "B", crate::CompareCatalogs::default(), &roster).unwrap(),
                crate::compare_plans(&plan, "A", counterpart, "B", &context),
                "comparison",
                plan.engine,
            );
        }
    }
}

#[test]
fn scoped_presentation_twins_preserve_demo_plan_output() {
    let roster = builtin_roster();
    for snapshot in demos() {
        let mut count = 0;
        for query in snapshot.queries() {
            if let Some(plan) = &query.plan {
                compare_presentation(
                    PlanView::resolve(plan, &roster).unwrap(),
                    ResolvedSnapshot::resolve(&snapshot, &roster).unwrap(),
                    query,
                );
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

    let mut foreign = scan_plan(Engine::Postgres, "public.orders", 1.0);
    foreign.facts_mut().current_type_schema = plan.facts().current_type_schema.clone();
    let foreign: Plan = serde_json::from_slice(&serde_json::to_vec(&foreign).unwrap()).unwrap();
    let postgres = Roster::new([Engine::Postgres]).unwrap();
    assert_eq!(
        PlanView::resolve(&foreign, &postgres).err(),
        Some(culprit_core::EngineRefusal::UnknownEngine { tag: "mssql".into() })
    );
    let admitted = PlanView::resolve(&foreign, &roster).unwrap();
    assert_eq!(view::plan_type_schema(&foreign).unwrap().summary, culprit_core::t!("view.plan_type_schema.restricted"));
    assert!(view::plan_type_schema_in(admitted).is_none());
    assert!(view::plan_view_resolved(admitted).current_type_schema.is_none());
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
        let scoped_workload = insights::mark_snapshot_in(admitted).unwrap();
        let scoped_keys = insights::mark_snapshot_keys_in(admitted).unwrap();
        assert_eq!(scoped_workload.len(), snapshot.queries().len());
        assert_eq!(scoped_keys.len(), snapshot.queries().len());
        for (index, query) in snapshot.queries().iter().enumerate() {
            same_bytes(
                &scoped_workload[index],
                &legacy_workload.queries()[index].plan,
                "workload plan catalog",
                snapshot.server.engine,
            );
            same_bytes(&scoped_keys[index], &legacy_keys.queries()[index].plan, "plan keys", snapshot.server.engine);
            let Some(plan) = &query.plan else { continue };
            let view = PlanView::resolve(plan, &roster).unwrap();
            let mut legacy = plan.clone();
            insights::mark_plan(&mut legacy, &snapshot);
            same_bytes(
                insights::mark_plan_in(view, admitted).unwrap(),
                legacy,
                "independent plan catalog",
                plan.engine,
            );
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

    let scoped = insights::mark_plan_in(view, admitted).unwrap();
    assert_eq!(scoped.engine, Engine::Mssql);
    assert_eq!(scoped.facts().statistics_maintenance.as_deref(), Some("UPDATE STATISTICS"));
    assert!(scoped.root.facts().table_indexes.is_none(), "a detached plan has no catalog association");
    let mut legacy = plan.clone();
    insights::mark_plan(&mut legacy, &snapshot);
    same_bytes(scoped, legacy, "mixed-owner catalog", plan.engine);

    let foreign_policy = admitted.engine().plan_policy();
    let before = serde_json::to_vec(&plan).unwrap();
    assert!(insights::mark_query_in(&mut plan, "SELECT * FROM orders", foreign_policy).is_err());
    assert_eq!(serde_json::to_vec(&plan).unwrap(), before);
}

fn scan_plan(engine: Engine, object: &str, cost: f64) -> Plan {
    let mut plan = crate::postgres::parse(
        r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Plan Rows":1,"Total Cost":1}}]"#,
        PlanKind::Estimated,
        None,
    )
    .unwrap();
    plan.engine = engine;
    plan.total_cost = cost;
    plan.root.subtree_cost = cost;
    plan.root.self_cost = cost;
    plan.root.object = Some(object.into());
    plan
}

fn workload_row(snapshot: &Snapshot, mut plan: Plan, statement: &str, last_seen: &str) -> QueryStat {
    let mut query = snapshot.queries()[0].clone();
    plan.statement = Some(statement.into());
    query.plan = Some(plan);
    query.text = statement.into();
    query.last_seen = Some(last_seen.into());
    query
}

#[test]
fn report_plan_catalog_requires_the_selected_row_and_same_owner() {
    let roster = builtin_roster();
    let snapshot: Snapshot = serde_json::from_str(POSTGRES).unwrap();
    let admitted = ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let row = &snapshot.queries()[0];
    let plan = scan_plan(Engine::Postgres, "public.orders", 1.0);
    let view = PlanView::resolve(&plan, &roster).unwrap();

    let detached = insights::mark_plan_in(view, admitted).unwrap();
    assert!(detached.root.facts().table_indexes.is_none());
    let fetched = insights::mark_report_plan_in(view, admitted, row).unwrap();
    assert!(fetched.root.props.contains_key(insights::TABLE_INDEXES));
    let mut previous = plan.clone();
    insights::mark_plan(&mut previous, &snapshot);
    same_bytes(&fetched, &previous, "selected report catalog", Engine::Postgres);

    let copied = row.clone();
    let foreign = scan_plan(Engine::Yugabyte, "public.orders", 1.0);
    let foreign = PlanView::resolve(&foreign, &roster).unwrap();
    let refusal: culprit_core::Error = culprit_core::EngineRefusal::InvalidSource.into();
    for (view, row) in [(view, &copied), (foreign, row)] {
        let error = insights::mark_report_plan_in(view, admitted, row).unwrap_err();
        same_bytes(error, &refusal, "report catalog source refusal", view.id());
    }
}

#[test]
fn catalog_marking_uses_the_snapshot_roster_for_detached_and_workload_plans() {
    let mut snapshot: Snapshot = serde_json::from_str(POSTGRES).unwrap();
    let stats = workload_row(
        &snapshot,
        scan_plan(Engine::Mssql, "public.orders", 1.0),
        "UPDATE STATISTICS public.orders",
        "2026-10-11T11:00:00Z",
    );
    let mut mysql = scan_plan(Engine::Mysql, "public.orders", 1.0);
    mysql.root.facts_mut().possible_index_names = vec!["orders_status_idx".into()];
    let keys = workload_row(&snapshot, mysql, "SELECT * FROM public.orders", "2026-10-11T11:00:00Z");
    let mut planless = keys.clone();
    planless.id = "planless-orders".into();
    planless.plan = None;
    snapshot.workload.as_mut().unwrap().queries = vec![stats, planless, keys];

    let postgres = Roster::new([Engine::Postgres]).unwrap();
    let mssql = Roster::new([Engine::Mssql]).unwrap();
    let mysql = Roster::new([Engine::Mysql]).unwrap();
    let stats = PlanView::resolve(snapshot.queries()[0].plan.as_ref().unwrap(), &mssql).unwrap();
    let keys = PlanView::resolve(snapshot.queries()[2].plan.as_ref().unwrap(), &mysql).unwrap();
    assert_eq!(
        ResolvedSnapshot::resolve(&snapshot, &postgres).err(),
        Some(culprit_core::EngineRefusal::UnknownEngine { tag: "mssql".into() })
    );
    let postgres_snapshot: Snapshot = serde_json::from_str(POSTGRES).unwrap();
    let excluded = ResolvedSnapshot::resolve(&postgres_snapshot, &postgres).unwrap();
    for (view, tag) in [(stats, "mssql"), (keys, "mysql")] {
        let refusal: culprit_core::Error = culprit_core::EngineRefusal::UnknownEngine { tag: tag.into() }.into();
        let error = insights::mark_plan_in(view, excluded).unwrap_err();
        assert_eq!(error.code, refusal.code);
        assert_eq!(error.message_source(), refusal.message_source());
        assert_eq!(error.hint_source(), refusal.hint_source());
    }

    let mut foreign_fact = scan_plan(Engine::Postgres, "public.orders", 1.0);
    foreign_fact.facts_mut().current_type_schema =
        Some(Box::new(culprit_core::telemetry::MssqlCurrentTypeSchema::unavailable(
            "2026-11-19T12:00:00Z".into(),
            culprit_core::telemetry::MssqlCurrentTypeSchemaStatus::Restricted,
        )));
    let elsewhere = builtin_roster();
    let foreign_fact = PlanView::resolve(&foreign_fact, &elsewhere).unwrap();
    let actual = insights::mark_plan_in(foreign_fact, excluded).unwrap_err();
    let expected: culprit_core::Error = culprit_core::EngineRefusal::UnknownEngine { tag: "mssql".into() }.into();
    assert_eq!(serde_json::to_value(actual).unwrap(), serde_json::to_value(expected).unwrap());

    let roster = builtin_roster();
    let admitted = ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let workload = insights::mark_snapshot_in(admitted).unwrap();
    assert_eq!(workload.len(), 3);
    assert!(workload[1].is_none());
    assert!(workload[2].is_some());
    for marked in [insights::mark_plan_in(stats, admitted).unwrap(), workload[0].clone().unwrap()] {
        assert_eq!(marked.facts().statistics_maintenance.as_deref(), Some("UPDATE STATISTICS"));
        let indexes = marked.root.facts().table_indexes.as_ref().unwrap();
        assert!(!indexes.is_empty());
        assert!(indexes.iter().all(|index| index.hash_columns.is_none()));
    }
    let marked = insights::mark_snapshot_keys_in(admitted).unwrap();
    assert_eq!(marked.len(), 3);
    assert!(marked[0].is_some());
    assert!(marked[1].is_none());
    let columns =
        marked[2].as_ref().and_then(|plan| plan.root.facts().possible_index_columns.as_deref()).unwrap_or_default();
    assert!(columns.is_empty(), "the PostgreSQL catalog cannot explain the MySQL plan's possible keys");
}

#[test]
fn malformed_workload_plans_refuse_the_batch_instead_of_looking_absent() {
    let roster = builtin_roster();
    let mut snapshot: Snapshot = serde_json::from_str(POSTGRES).unwrap();
    let ordinary = scan_plan(Engine::Postgres, "public.orders", 1.0);
    let mut live = ordinary.clone();
    for _ in 0..culprit_core::MAX_PLAN_DEPTH {
        let child = std::mem::replace(&mut live.root, ordinary.root.clone());
        live.root.children.push(child);
    }
    let good = workload_row(&snapshot, live, "SELECT * FROM public.orders", "2026-10-11T11:00:00Z");
    let mut absent = good.clone();
    absent.plan = None;
    snapshot.workload.as_mut().unwrap().queries = vec![absent, good.clone()];
    let batch = [insights::mark_snapshot_in, insights::mark_snapshot_keys_in];
    for mark in batch {
        let checked = ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let marked = mark(checked).unwrap();
        assert!(marked[0].is_none());
        assert_eq!(marked[1].as_ref().unwrap().depth(), culprit_core::MAX_PLAN_DEPTH + 1);
    }

    let mut foreign = ordinary;
    foreign.facts_mut().current_type_schema =
        Some(Box::new(culprit_core::telemetry::MssqlCurrentTypeSchema::unavailable(
            "2026-11-19T12:00:00Z".into(),
            culprit_core::telemetry::MssqlCurrentTypeSchemaStatus::Restricted,
        )));
    let mut malformed = good;
    malformed.plan = Some(foreign);
    snapshot.workload.as_mut().unwrap().queries.push(malformed);
    let checked = ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    for mark in batch {
        assert_eq!(mark(checked).err(), Some(culprit_core::EngineRefusal::InvalidSource));
    }
}

#[test]
fn workload_marks_use_the_rows_own_statement_clock_and_plan_system_objects() {
    let mut snapshot: Snapshot = serde_json::from_str(MSSQL).unwrap();
    let ordinary = scan_plan(Engine::Mssql, "public.removed_orders", 1.0);
    let recent =
        workload_row(&snapshot, ordinary.clone(), "SELECT * FROM public.removed_orders", "2026-10-11T11:00:00Z");
    let mut stopped =
        workload_row(&snapshot, ordinary, "UPDATE STATISTICS public.removed_orders", "2026-10-09T11:00:00Z");
    stopped.plan.as_mut().unwrap().statement = Some("SELECT * FROM public.removed_orders".into());
    let system = workload_row(
        &snapshot,
        scan_plan(Engine::Mssql, "master.orders", 1.0),
        "SELECT * FROM master.orders",
        "2026-10-09T11:00:00Z",
    );
    snapshot.workload.as_mut().unwrap().window_end = Some("2026-10-11T12:00:00Z".into());
    snapshot.workload.as_mut().unwrap().queries = vec![recent, stopped, system];

    let roster = builtin_roster();
    let admitted = ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let plans = insights::mark_snapshot_in(admitted).unwrap();
    let [Some(recent), Some(stopped), Some(system)] = plans.as_slice() else {
        panic!("all three attached workload plans must be marked");
    };
    assert!(recent.facts().statistics_maintenance.is_none());
    assert!(recent.root.facts().table_missing.is_none());
    assert_eq!(stopped.facts().statistics_maintenance.as_deref(), Some("UPDATE STATISTICS"));
    assert_eq!(stopped.root.facts().table_missing.as_deref(), Some("public.removed_orders"));
    assert!(system.root.facts().table_missing.is_none(), "the SQL Server plan exempts master");

    let detached = PlanView::resolve(snapshot.queries()[1].plan.as_ref().unwrap(), &roster).unwrap();
    let detached = insights::mark_plan_in(detached, admitted).unwrap();
    assert!(detached.facts().statistics_maintenance.is_none(), "a detached plan reads its own SELECT");
    assert!(detached.root.facts().table_missing.is_none(), "a detached plan has no stop time");

    let mut saved = snapshot;
    insights::mark_snapshot(&mut saved);
    for (scoped, row) in plans.iter().zip(saved.queries()) {
        same_bytes(scoped, &row.plan, "stopped workload", Engine::Mssql);
    }
}

#[test]
fn workload_logical_rows_require_both_catalog_and_plan_owners() {
    let roster = builtin_roster();
    for fixture in [POSTGRES, include_str!("../../../fixtures/yugabyte-demo.json")] {
        let mut snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
        let owner = snapshot.server.engine;
        let mut rows = Vec::new();
        for plan_owner in [Engine::Postgres, Engine::Yugabyte] {
            let mut plan = scan_plan(plan_owner, "public.orders", 1.0);
            plan.root.table_rows = Some(42.0);
            rows.push(workload_row(&snapshot, plan, "SELECT * FROM public.orders", "2026-10-11T11:00:00Z"));
        }
        snapshot.workload.as_mut().unwrap().queries = rows;
        let marked = insights::mark_snapshot_in(ResolvedSnapshot::resolve(&snapshot, &roster).unwrap()).unwrap();
        let [Some(postgres), Some(yugabyte)] = marked.as_slice() else {
            panic!("both workload plans must be marked");
        };
        assert_eq!(postgres.root.table_rows, Some(42.0));
        let expected = if owner == Engine::Yugabyte { Some(20_000.0) } else { Some(42.0) };
        assert_eq!(yugabyte.root.table_rows, expected, "catalog owner {owner}");
    }
}

#[test]
fn hottest_estimated_step_uses_the_plans_work_threshold() {
    let roster = builtin_roster();
    for (engine, expected) in [(Engine::Mssql, Some(1.0)), (Engine::Postgres, None)] {
        // Cost 1 clears SQL Server's 0.1 threshold and falls below PostgreSQL's 250.
        let plan = scan_plan(engine, "public.orders", 1.0);
        let admitted = PlanView::resolve(&plan, &roster).unwrap();
        let share = hottest(view::hottest_step_in(admitted));
        assert_eq!(share, expected.map(|share| (plan.root.id, share, None)), "{engine}");
        same_bytes(share, hottest(view::hottest_step(&plan)), "estimated share", engine);
    }
}

#[test]
fn timed_plan_shows_measured_work_and_owner_triggers_while_progress_shows_estimated_share() {
    let roster = builtin_roster();
    let mut plan = scan_plan(Engine::Postgres, "public.orders", 300.0);
    plan.kind = PlanKind::Actual;
    plan.root.act_time_ms = Some(20.0);
    plan.facts_mut().trigger_timings = vec![culprit_core::actual::TriggerTiming {
        name: "audit_orders".into(),
        relation: Some("public.orders".into()),
        time_ms: 2.0,
        calls: Some(1.0),
    }];
    let admitted = PlanView::resolve(&plan, &roster).unwrap();
    let displayed = view::plan_view_resolved(admitted);
    assert_eq!(hottest(view::hottest_step_in(admitted)), Some((plan.root.id, 1.0, Some(20.0))));
    assert_eq!(displayed.hottest_time, Some(plan.root.id));
    assert_eq!(displayed.nodes[0].own_ms, Some(20.0));
    let triggers = &displayed.actual.as_ref().unwrap().triggers;
    assert_eq!(triggers.iter().map(|trigger| trigger.name.as_str()).collect::<Vec<_>>(), ["audit_orders"]);
    same_bytes(displayed, view::plan_view_standalone(&plan), "actual layout", plan.engine);
    let progress = view::present_progress_plan_in(admitted);
    assert_eq!(progress.kind, PlanKind::Estimated);
    assert_eq!(progress.hottest_cost, Some(plan.root.id));
    assert_eq!(progress.nodes[0].cost_share, Some(1.0));
    assert!(progress.actual.is_none());
    assert!(progress.nodes[0].own_ms.is_none());
    let mut unsupported = plan.clone();
    unsupported.engine = Engine::Mysql;
    assert_eq!(PlanView::resolve(&unsupported, &roster).err(), Some(culprit_core::EngineRefusal::InvalidSource));
    unsupported.facts_mut().trigger_timings.clear();
    let admitted = PlanView::resolve(&unsupported, &roster).unwrap();
    let displayed = view::plan_view_resolved(admitted);
    assert_eq!(displayed.hottest_time, Some(unsupported.root.id));
    assert!(displayed.actual.as_ref().unwrap().triggers.is_empty());
    same_bytes(displayed, view::plan_view_standalone(&unsupported), "actual layout", unsupported.engine);

    view::present_progress_plan(&mut plan);
    same_bytes(Some(progress), plan.view, "in-flight layout", plan.engine);
}

#[test]
fn admitted_mysql_uncosted_sort_withholds_shares_with_the_saved_wording() {
    culprit_core::i18n::scope("en", || {
        let roster = builtin_roster();
        let mut plan = scan_plan(Engine::Mysql, "public.orders", 2_000.0);
        let mut sort = plan.root.clone();
        sort.id += 1;
        sort.kind = NodeKind::Sort;
        sort.op = "Sort".into();
        sort.detail = Some("using filesort".into());
        sort.self_cost = 0.0;
        sort.subtree_cost = 0.0;
        plan.root.children.push(sort);
        let admitted = PlanView::resolve(&plan, &roster).unwrap();
        let expected = "`Sort` (using filesort) has no cost of its own in the plan, so no share is given.";
        assert_eq!(export::shares_note_standalone(&plan).as_deref(), Some(expected));
        assert_eq!(export::shares_note_in(admitted, None).as_deref(), Some(expected));
        let displayed = view::plan_view_resolved(admitted);
        assert!(!displayed.states_shares);
        assert!(displayed.nodes[1].uncosted);
        assert_eq!(displayed.cost_note.as_deref(), Some(expected));
    });
}

#[test]
fn scoped_plan_measurements_and_insights_reject_unrelated_operands() {
    let roster = builtin_roster();
    let mut snapshot: Snapshot = serde_json::from_str(POSTGRES).unwrap();
    let plan = scan_plan(Engine::Mysql, "public.orders", 1.0);
    let mut row = workload_row(&snapshot, plan, "SELECT * FROM orders", "2026-10-11T11:00:00Z");
    row.executions = 1.0;
    row.rows = Some(1.0);
    row.logical_reads = Some(256.0);
    row.plans.clear();
    row.plan_id = None;
    row.plan_history = None;
    let mut other = row.clone();
    other.id = "different-query".into();
    other.logical_reads = Some(8192.0);
    snapshot.workload.as_mut().unwrap().queries = vec![row, other];

    let admitted = ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let [row, other] = snapshot.queries() else { panic!("two attached plans") };
    let view = PlanView::resolve(row.plan.as_ref().unwrap(), &roster).unwrap();
    let other_view = PlanView::resolve(other.plan.as_ref().unwrap(), &roster).unwrap();
    let matched = insights::WorkloadPlan::open(view, admitted, row).unwrap();
    assert!(matches!(matched.context().read_unit, culprit_core::engines::ReadUnit::Pages));
    assert!(insights::WorkloadPlan::open(view, admitted, other).is_none());
    assert!(insights::WorkloadPlan::open(view, admitted, &row.clone()).is_none());
    assert!(export::shares_note_in(other_view, Some(&matched)).is_none());
    assert!(view::with_insights_in(other_view, &matched).is_none());
    assert!(export::no_share_reason_in(view, &other_view.wire().root, Some(&matched)).is_none());
    assert!(export::finding_no_share_reason_in(view, &other_view.wire().root, Some(&matched)).is_none());
    assert!(export::no_share_reason_in(view, &view.wire().root, Some(&matched)).is_some());
    assert_eq!(view::with_insights_in(view, &matched).unwrap().query.unwrap().query_id, row.id);
}

#[test]
fn scoped_insights_rederive_evidence_from_the_admitted_plan() {
    let roster = builtin_roster();
    let mut plan = scan_plan(Engine::Mssql, "dbo.orders", 2_000.0);
    plan.root.kind = NodeKind::Spool;
    plan.root.op = "Index Spool".into();
    plan.root.detail = Some("Eager Spool".into());
    plan.root.facts_mut().index_spool = Some(culprit_core::plan_facts::PlanIndexSpool::Eager);
    let mut scan = scan_plan(Engine::Mssql, "dbo.orders", 100.0).root;
    scan.id = plan.root.id + 1;
    scan.est_rows = 10_000.0;
    plan.root.children.push(scan);

    let supplied = unrelated_insight(plan.root.id);
    // Model the wire boundary: the caller can fill the cached annotations but owns no analysis proof.
    plan.insights = Some(insights::PlanInsights { scan_context: None, items: vec![supplied], note: None });
    let wire = serde_json::to_string(&plan).unwrap();
    let plan: Plan = serde_json::from_str(&wire).unwrap();
    let view = PlanView::resolve(&plan, &roster).unwrap();
    let admitted = insights::insight_set_in(view);
    let supplied = &plan.insights.as_ref().unwrap().items[0];
    assert!(admitted.stated_share(supplied).is_none());
    assert!(!admitted.insights().items.iter().any(|item| item.rule == supplied.rule));

    let actual = admitted.insights().items.iter().find(|item| item.rule == "eager-spool").unwrap();
    assert_eq!(actual.nodes, [plan.root.id]);
    assert!(admitted.stated_share(actual).is_some());
    assert!(admitted.stated_share(&actual.clone()).is_none());
}

#[test]
fn catalog_number_interpretation_is_declared_for_every_owner() {
    let roster = builtin_roster();
    for id in Engine::ALL {
        let facts = roster.require(&id).unwrap().plan_policy().catalog_numbers();
        assert_eq!(facts.logical_table_row_estimates, id == Engine::Yugabyte, "{id}");
        assert_eq!(
            facts.parallel_settings.map(|names| (
                names.cost_threshold,
                names.server_max_degree,
                names.database_max_degree
            )),
            (id == Engine::Mssql).then_some(("cost threshold for parallelism", "max degree of parallelism", "MAXDOP")),
            "{id}"
        );
    }
}

#[test]
fn attached_catalog_stamps_numeric_facts_only_from_their_owner() {
    let roster = builtin_roster();
    let mut postgres: Snapshot = serde_json::from_str(POSTGRES).unwrap();
    let yugabyte: Snapshot = serde_json::from_str(include_str!("../../../fixtures/yugabyte-demo.json")).unwrap();
    let mut plan = scan_plan(Engine::Yugabyte, "public.orders", 1.0);
    plan.root.table_rows = Some(42.0);
    for (snapshot, expected) in [(&postgres, 42.0), (&yugabyte, 20_000.0)] {
        let mut attached = snapshot.clone();
        attached.workload.as_mut().unwrap().queries[0].plan = Some(plan.clone());
        let admitted = ResolvedSnapshot::resolve(&attached, &roster).unwrap();
        let view = PlanView::resolve(attached.queries()[0].plan.as_ref().unwrap(), &roster).unwrap();
        let scoped = insights::mark_plan_in(view, admitted).unwrap();
        assert_eq!(scoped.root.table_rows, Some(expected), "{}", snapshot.server.engine);
        let mut saved = plan.clone();
        insights::mark_plan(&mut saved, snapshot);
        assert_eq!(saved.root.table_rows, Some(expected), "saved {}", snapshot.server.engine);
    }

    let sql_server: Snapshot = serde_json::from_str(MSSQL).unwrap();
    let setting = sql_server
        .settings
        .iter()
        .find(|setting| {
            setting.name.eq_ignore_ascii_case("cost threshold for parallelism") && setting.scope == "server"
        })
        .expect("SQL Server demo's parallelism threshold")
        .clone();
    let threshold = setting.value.parse::<f64>().unwrap();
    postgres.settings.push(setting);
    let mut plan = scan_plan(Engine::Mssql, "public.orders", 1.0);
    plan.facts_mut().cost_threshold_for_parallelism = Some(999.0);
    for (snapshot, expected) in [(&postgres, 999.0), (&sql_server, threshold)] {
        let mut attached = snapshot.clone();
        attached.workload.as_mut().unwrap().queries[0].plan = Some(plan.clone());
        let admitted = ResolvedSnapshot::resolve(&attached, &roster).unwrap();
        let view = PlanView::resolve(attached.queries()[0].plan.as_ref().unwrap(), &roster).unwrap();
        let scoped = insights::mark_plan_in(view, admitted).unwrap();
        assert_eq!(scoped.facts().cost_threshold_for_parallelism, Some(expected), "{}", snapshot.server.engine);
        let mut saved = plan.clone();
        insights::mark_plan(&mut saved, snapshot);
        assert_eq!(saved.facts().cost_threshold_for_parallelism, Some(expected), "saved {}", snapshot.server.engine);
    }
}

#[test]
fn catalog_marks_require_the_recorded_plan_and_its_own_catalog() {
    let full = builtin_roster();
    let postgres: Snapshot = serde_json::from_str(POSTGRES).unwrap();
    let mut yugabyte: Snapshot = serde_json::from_str(include_str!("../../../fixtures/yugabyte-demo.json")).unwrap();
    let mut recorded = scan_plan(Engine::Yugabyte, "public.orders", 1.0);
    recorded.root.table_rows = Some(42.0);
    let attached = yugabyte.workload.as_mut().unwrap().queries.first_mut().unwrap();
    attached.plan = Some(recorded.clone());
    let recorded = yugabyte.queries()[0].plan.as_ref().unwrap();
    let view = PlanView::resolve(recorded, &full).unwrap();
    let same = ResolvedSnapshot::resolve(&yugabyte, &full).unwrap();
    let matching = insights::mark_plan_in(view, same).unwrap();
    assert_eq!(matching.root.table_rows, Some(20_000.0));
    assert!(matching.root.facts().table_indexes.as_ref().unwrap().iter().any(|index| index.hash_columns.is_some()));

    let mut different = yugabyte.clone();
    different.server.database = "other_orders".into();
    if let Some(identity) = &mut different.identity {
        identity.database = different.server.database.clone();
    }
    let other = ResolvedSnapshot::resolve(&different, &full).unwrap();
    let other_db = insights::mark_plan_in(view, other).unwrap();
    assert_eq!(other_db.root.table_rows, Some(42.0));
    assert!(other_db.root.facts().table_indexes.is_none());

    // Different owners can deliberately share a workload. The catalog still describes only its owner.
    let mut mixed = yugabyte.clone();
    let foreign = scan_plan(Engine::Postgres, "public.orders", 1.0);
    mixed.workload.as_mut().unwrap().queries[0].plan = Some(foreign);
    let admitted = ResolvedSnapshot::resolve(&mixed, &full).unwrap();
    let foreign = mixed.queries()[0].plan.as_ref().unwrap();
    let foreign_view = PlanView::resolve(foreign, &full).unwrap();
    let batch = insights::mark_snapshot_in(admitted).unwrap();
    let detached = insights::mark_plan_in(foreign_view, admitted).unwrap();
    let postgres_only = Roster::new([Engine::Postgres]).unwrap();
    let reader = crate::admission::PlanRoster::new(&postgres_only, &[]);
    for marked in [batch[0].as_ref().unwrap(), &detached] {
        let indexes = marked.root.facts().table_indexes.as_ref().expect("portable index columns");
        assert!(indexes.iter().all(|index| index.hash_columns.is_none()));
        assert!(indexes.iter().any(|index| index.name == "orders_pkey" && !index.columns.is_empty()));
        assert!(reader.open(marked).is_ok(), "standalone PostgreSQL must not claim YugabyteDB");
    }
    let scoped = insights::mark_plan_in(view, ResolvedSnapshot::resolve(&postgres, &full).unwrap()).unwrap();
    assert!(scoped.root.facts().table_indexes.is_none());
}

#[test]
fn matching_names_do_not_qualify_foreign_column_types_or_possible_keys() {
    let roster = builtin_roster();
    let mut mssql: Snapshot = serde_json::from_str(MSSQL).unwrap();
    let mut mysql: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mysql-demo.json")).unwrap();
    let mut conversion = scan_plan(Engine::Mssql, "shop.orders", 1.0);
    conversion.root.predicate = Some("CONVERT_IMPLICIT(nvarchar(64),[shop].[orders].[status],0)=[@p1]".into());
    let column = mssql.columns.iter_mut().find(|c| c.table == "orders" && c.name == "status").unwrap();
    column.data_type = "nvarchar(64)".into();
    let foreign_column = mysql.columns.iter_mut().find(|c| c.table == "orders" && c.name == "status").unwrap();
    foreign_column.data_type.clone_from(&column.data_type);
    for (snapshot, should_mark) in [(&mssql, true), (&mysql, false)] {
        let mut attached = (*snapshot).clone();
        attached.workload.as_mut().unwrap().queries[0].plan = Some(conversion.clone());
        let admitted = ResolvedSnapshot::resolve(&attached, &roster).unwrap();
        let marked = insights::mark_snapshot_in(admitted).unwrap();
        assert_eq!(!marked[0].as_ref().unwrap().facts().changed_columns.is_empty(), should_mark);
    }

    let index = mysql.indexes.iter().find(|i| i.table == "orders" && !i.key_names().is_empty()).unwrap().clone();
    let mut key_plan = scan_plan(Engine::Mysql, &format!("{}.{}", index.schema, index.table), 1.0);
    key_plan.root.facts_mut().possible_index_names = vec![index.name.clone()];
    let foreign = mssql.indexes.iter_mut().find(|i| i.schema == index.schema && i.table == index.table).unwrap();
    foreign.name.clone_from(&index.name);
    for (snapshot, should_mark) in [(&mysql, true), (&mssql, false)] {
        let mut attached = (*snapshot).clone();
        attached.workload.as_mut().unwrap().queries[0].plan = Some(key_plan.clone());
        let admitted = ResolvedSnapshot::resolve(&attached, &roster).unwrap();
        let plans = insights::mark_snapshot_keys_in(admitted).unwrap();
        assert_eq!(plans[0].as_ref().unwrap().root.facts().possible_index_columns.is_some(), should_mark);
    }
}

#[test]
fn scoped_catalog_renders_each_admitted_maxdop_source_separately() {
    culprit_core::i18n::scope("en", || {
        let roster = builtin_roster();
        let mut snapshot: Snapshot = serde_json::from_str(MSSQL).unwrap();
        let mut plan = scan_plan(Engine::Mssql, "shop.orders", 542.0);
        plan.root.kind = NodeKind::Join;
        plan.root.op = "Hash Match".into();
        plan.root.est_rows = 500_000.0;
        plan.facts_mut().parallelism_blocker = Some("MaxDOPSetToOne".into());
        snapshot.workload.as_mut().unwrap().queries[0].plan = Some(plan);
        let template = snapshot.settings[0].clone();
        for (database, server, expected) in [
            ("0", "1", "This plan runs on one CPU because the server's max degree of parallelism is 1"),
            ("1", "0", "This plan runs on one CPU because the database's MAXDOP setting is 1"),
        ] {
            snapshot.settings = [
                ("MAXDOP", "database", database),
                ("max degree of parallelism", "server", server),
                ("cost threshold for parallelism", "server", "5"),
            ]
            .into_iter()
            .map(|(name, scope, value)| {
                let mut setting = template.clone();
                setting.name = name.into();
                setting.scope = scope.into();
                setting.value = value.into();
                setting
            })
            .collect();
            let snapshot = ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
            let plan = snapshot.wire().queries()[0].plan.as_ref().unwrap();
            let view = PlanView::resolve(plan, &roster).unwrap();
            let plan = insights::mark_plan_in(view, snapshot).unwrap();
            let view = PlanView::resolve(&plan, &roster).unwrap();
            let output = insights::insight_set_in(view);
            let advice = output.insights().items.iter().find(|item| item.rule == "parallelism-blocked").unwrap();
            assert_eq!(advice.title, expected);
        }
    });
}
