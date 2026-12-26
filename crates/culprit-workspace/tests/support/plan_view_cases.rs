//! Shared inputs for native regression tests and the web renderer's generated contract fixtures.
use culprit_core::{PlanVariant, QueryStat, SnapshotDraft as Snapshot};
use culprit_model::plan::{NodeKind, PlanKind, PlanNode};
use culprit_portable_roster::BuiltinPlan as Plan;
use serde::Serialize;

#[derive(Serialize)]
pub struct Case {
    pub name: String,
    pub plan: Plan,
    pub query: Option<QueryStat>,
}

/// What kind of waiting a recorded progress frame shows, by the rules of the engine it came from.
pub fn wait_class(frame: &serde_json::Value) -> serde_json::Value {
    let roster = culprit_portable_roster::builtin_roster();
    let engine = serde_json::from_value(frame["engine"].clone()).unwrap();
    let waits = culprit_core::own_policies(&roster.require(&engine).unwrap().id()).wait_rules;
    serde_json::json!(frame["wait"].as_str().and_then(|wait| waits.class(wait)))
}

/// How far along a recorded frame's operators are, from their counters.
pub fn assessed_nodes(frame: &serde_json::Value) -> serde_json::Value {
    let mut nodes: Vec<culprit_model::actual::NodeProgress> = serde_json::from_value(frame["nodes"].clone()).unwrap();
    for node in &mut nodes {
        node.assess();
    }
    serde_json::to_value(nodes).unwrap()
}

fn base() -> (Plan, QueryStat) {
    let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let mut query = snapshot.workload.unwrap().queries.remove(0);
    let fixture = query.plan.take().unwrap();
    let mut plan = fixture.portable().clone();
    plan.raw = None;
    plan.view = None;
    plan.insights = None;
    plan.index_hints.clear();
    plan.warnings.clear();
    plan.props.clear();
    // A blank plan: each case states the facts a parser records, and the properties its engine displays.
    plan.facts = Default::default();
    plan.kind = PlanKind::Estimated;
    plan.total_cost = 0.001;
    plan.statement = Some("SELECT id FROM shop.widgets WHERE id = @id".into());
    let n = &mut plan.root;
    n.id = 0;
    n.children.clear();
    n.kind = NodeKind::Seek;
    n.op = "Index Seek".into();
    n.detail = None;
    n.object = None;
    n.index = None;
    n.names = Default::default();
    n.predicate = None;
    n.seek_predicate = None;
    n.props.clear();
    n.facts = Default::default();
    n.warnings.clear();
    n.est_rows = 1.0;
    n.est_executions = 1.0;
    n.subtree_cost = 0.001;
    n.self_cost = 0.001;
    n.act_rows = None;
    n.act_executions = None;
    n.act_time_ms = None;
    n.runtime = None;
    n.table_rows = None;
    n.rows_read = None;
    query.text = plan.statement.clone().unwrap();
    query.plan_id = None;
    query.plans.clear();
    query.executions = 100.0;
    query.rows = Some(100.0);
    query.logical_reads = Some(7200.0);
    query.total_time_ms = 100.0;
    query.mean_time_ms = 1.0;
    query.max_time_ms = None;
    query.stddev_time_ms = None;
    query.cpu_time_ms = None;
    query.physical_reads = None;
    query.temporary_work = None;
    query.first_seen = None;
    query.last_seen = None;
    query.rows_affected = None;
    query.costs = None;
    query.spread = None;
    query.requests = None;
    query.resolved_write_target = None;
    query.parameters = None;
    query.object_name = None;
    query.waits.clear();
    query.trend = None;
    (Plan::new(plan).unwrap(), query)
}

fn variant(id: &str, mean: f64, reads: f64) -> PlanVariant {
    serde_json::from_value(serde_json::json!({
        "id":id,"executions":10.0,"mean_time_ms":mean,"total_time_ms":mean*10.0,
        "logical_reads":reads*10.0,"first_seen":null,"last_seen":null,"is_forced":false,
        "min_time_ms":null,"max_time_ms":null,"stddev_time_ms":null,"compiled":null,"cpu_time_ms":null
    }))
    .unwrap()
}

pub fn with_plan<R>(
    plan: &Plan,
    query: Option<&QueryStat>,
    project: impl FnOnce(
        culprit_portable_roster::PlanView<'_>,
        Option<&culprit_core::analysis::plan_runs::WorkloadPlan<'_>>,
    ) -> R,
) -> R {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&plan.engine).unwrap();
    let Some(query) = query else {
        return project(culprit_portable_roster::PlanView::resolve(plan, &roster).unwrap(), None);
    };
    let file = format!("{}-demo.json", culprit_model::wire_name(&plan.engine));
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures").join(file);
    let mut snapshot: Snapshot = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut query = query.clone();
    query.plan = Some(plan.clone());
    snapshot.workload.as_mut().unwrap().queries = vec![query];
    let snapshot = culprit_core::ResolvedSnapshot::open(&snapshot, &roster, owner).unwrap();
    let row = &snapshot.wire().queries()[0];
    let view = culprit_portable_roster::PlanView::resolve(row.plan.as_ref().unwrap(), &roster).unwrap();
    let workload = culprit_core::analysis::plan_runs::WorkloadPlan::open(view, snapshot, row).unwrap();
    project(view, Some(&workload))
}

#[cfg(test)]
pub fn cheap_plan_runs(plan: &Plan, query: Option<&QueryStat>) -> culprit_plans::insights::CheapPlanRuns {
    with_plan(plan, query, |view, workload| {
        culprit_plans::insights::cheap_plan_runs_in(
            culprit_core::analysis::plan_presentation::PlanInput::from_view(view).portable(),
            workload.map(culprit_core::analysis::plan_runs::WorkloadPlan::context),
        )
    })
}

#[cfg(test)]
pub fn shares_note(plan: &Plan, query: Option<&QueryStat>) -> Option<String> {
    with_plan(plan, query, |view, workload| {
        culprit_plans::export::shares_note_in(
            culprit_core::analysis::plan_presentation::PlanInput::from_view(view).portable(),
            workload.map(culprit_core::analysis::plan_runs::WorkloadPlan::context),
        )
    })
}

pub fn plan_view(plan: &Plan, query: Option<&QueryStat>) -> culprit_model::plan::view::PlanView {
    with_plan(plan, query, |view, workload| {
        if let Some(workload) = workload {
            culprit_core::analysis::plan_presentation::with_insights_in(view, workload).unwrap().unwrap()
        } else {
            culprit_core::analysis::plan_presentation::plan_view_resolved(view).unwrap()
        }
    })
}

fn finish(name: &str, mut plan: Plan, query: Option<QueryStat>) -> Case {
    let insights = with_plan(&plan, None, |view, _| {
        culprit_core::analysis::plan_presentation::insight_set_in(view).unwrap().insights().clone()
    });
    plan.edit_portable(|plan| {
        plan.insights = Some(insights);
        Ok(())
    })
    .unwrap();
    let view = plan_view(&plan, query.as_ref());
    plan.edit_portable(|plan| {
        plan.view = Some(view);
        Ok(())
    })
    .unwrap();
    Case { name: name.into(), plan, query }
}

fn timed(template: &PlanNode, id: u32, ms: Option<f64>, children: Vec<PlanNode>) -> PlanNode {
    let mut node = template.clone();
    node.id = id;
    node.act_time_ms = ms;
    node.act_rows = Some(1.0);
    node.act_executions = Some(1.0);
    node.children = children;
    node.self_cost = 1.0;
    node.subtree_cost = 1.0;
    node
}

pub fn cases() -> Vec<Case> {
    let (plan, query) = base();
    let mut cases = vec![finish("wide-read", plan.clone(), Some(query.clone()))];
    let mut variants = query.clone();
    variants.plans = vec![variant("fast", 1.0, 2.0), variant("slow", 20.0, 322.0)];
    variants.plan_id = Some("slow".into());
    cases.push(finish("slow-variant", plan.clone(), Some(variants.clone())));
    variants.plan_id = Some("fast".into());
    cases.push(finish("fast-variant", plan.clone(), Some(variants.clone())));
    variants.plans[1].logical_reads = Some(20.0);
    variants.plan_id = Some("slow".into());
    cases.push(finish("slow-duration", plan.clone(), Some(variants)));
    let mut outlier = query.clone();
    outlier.executions = 4.0;
    outlier.rows = Some(4.0);
    outlier.logical_reads = Some(4.0);
    outlier.total_time_ms = 2404.0;
    outlier.mean_time_ms = 601.0;
    outlier.max_time_ms = Some(2400.0);
    cases.push(finish("outlier", plan.clone(), Some(outlier.clone())));
    let mut small = plan.portable().clone();
    small.root.kind = NodeKind::Scan;
    small.root.op = "Table Scan".into();
    small.root.object = Some("shop.widgets".into());
    small.root.names.relation = Some(culprit_model::PlanRelationName {
        catalog: None,
        schema: Some(culprit_model::SqlIdent::new("shop").unwrap()),
        relation: culprit_model::SqlIdent::new("widgets").unwrap(),
    });
    small.root.table_rows = Some(3900.0);
    small.root.rows_read = Some(3900.0);
    outlier.mean_time_ms = 1.0;
    outlier.total_time_ms = 4.0;
    outlier.max_time_ms = None;
    cases.push(finish("small-scan", Plan::new(small).unwrap(), Some(outlier)));
    cases.push(finish("retained-old", plan.clone(), Some(query.clone())));
    let mut newer = query;
    newer.logical_reads = Some(75_000.0);
    newer.mean_time_ms = 50.0;
    newer.total_time_ms = 5000.0;
    cases.push(finish("retained-new", plan.clone(), Some(newer)));

    let mut trigger = plan.portable().clone();
    trigger.engine = culprit_portable_roster::engine_ids::POSTGRES;
    trigger.kind = PlanKind::Actual;
    trigger.root = timed(&plan.root, 0, Some(10.0), vec![]);
    trigger.root.kind = NodeKind::Modify;
    trigger.root.op = "Update".into();
    trigger.total_cost = 1.0;
    trigger.props.insert("MemoryGrantedKB".into(), "1024".into());
    trigger.props.insert(
        "Triggers".into(),
        r#"[{"Trigger Name":"audit","Relation":"items","Time":120.5,"Calls":10},{"Trigger Name":"invalid","Time":-1}]"#
            .into(),
    );
    trigger.facts.memory_granted_kb = Some(1024.0);
    trigger.facts.trigger_timings = vec![culprit_model::actual::TriggerTiming {
        name: "audit".into(),
        relation: Some("items".into()),
        time_ms: 120.5,
        calls: Some(10.0),
    }];
    cases.push(finish("triggers", Plan::new(trigger).unwrap(), None));
    let mut rows_only = plan.portable().clone();
    rows_only.kind = PlanKind::Actual;
    rows_only.total_cost = 1.0;
    rows_only.root = timed(&plan.root, 0, Some(0.0), vec![]);
    rows_only.props.insert("CpuMs".into(), "0".into());
    rows_only.facts.cpu_ms = Some(0.0);
    cases.push(finish("rows-only", Plan::new(rows_only).unwrap(), None));

    let mut workers = plan.portable().clone();
    workers.kind = PlanKind::Actual;
    workers.total_cost = 1.0;
    workers.root = timed(&plan.root, 0, Some(10.0), vec![]);
    workers.root.est_rows = 100_000.0;
    workers.root.act_rows = Some(100_000.0);
    workers.root.act_executions = Some(2.0);
    workers.root.props.insert(culprit_model::plan::PARALLEL_THREADS.into(), "2".into());
    workers.root.facts_mut().parallel_threads = Some(2);
    workers.root.runtime =
        Some(culprit_model::actual::NodeRuntime { thread_rows: vec![95_000.0, 5_000.0], ..Default::default() });
    workers.props.insert("UsedThreads".into(), "2".into());
    workers.facts.used_threads = Some(2);
    cases.push(finish("workers", Plan::new(workers).unwrap(), None));

    let mut batch = plan.portable().clone();
    batch.kind = PlanKind::Actual;
    batch.total_cost = 10.0;
    let mut join = timed(
        &plan.root,
        3,
        Some(7.0),
        vec![timed(&plan.root, 4, Some(10.0), vec![]), timed(&plan.root, 5, Some(6.0), vec![])],
    );
    let batch_mode = |node: &mut culprit_model::plan::PlanNode| {
        node.props.insert("ActualExecutionMode".into(), "Batch".into());
        node.facts_mut().actual_execution_mode = Some(culprit_model::plan::facts::PlanExecutionMode::Batch);
    };
    join.children.iter_mut().for_each(batch_mode);
    batch_mode(&mut join);
    let mut hash = timed(&plan.root, 2, Some(15.0), vec![join]);
    batch_mode(&mut hash);
    let mut compute = timed(&plan.root, 1, None, vec![hash]);
    compute.kind = NodeKind::Compute;
    compute.op = "Compute Scalar".into();
    batch.root = timed(&plan.root, 0, Some(47.0), vec![compute]);
    cases.push(finish("batch-mode", Plan::new(batch).unwrap(), None));

    let mut error = plan.portable().clone();
    error.engine = culprit_portable_roster::engine_ids::POSTGRES;
    error.kind = PlanKind::Actual;
    error.total_cost = 10.0;
    let mut scan = timed(&plan.root, 1, Some(90.0), vec![]);
    scan.op = "Seq Scan".into();
    scan.kind = NodeKind::Scan;
    scan.est_rows = 10.0;
    scan.act_rows = Some(50_000.0);
    scan.self_cost = 9.0;
    error.root = timed(&plan.root, 0, Some(100.0), vec![scan]);
    error.root.op = "Aggregate".into();
    error.root.kind = NodeKind::Aggregate;
    cases.push(finish("estimate-origin", Plan::new(error).unwrap(), None));

    let mut partial = plan.portable().clone();
    partial.kind = PlanKind::Actual;
    partial.total_cost = 10.0;
    let template = partial.root.clone();
    partial.root = timed(
        &template,
        0,
        Some(100.0),
        vec![timed(&template, 1, None, vec![]), timed(&template, 2, Some(20.0), vec![])],
    );
    let mut partial = Plan::new(partial).unwrap();
    cases.push(finish("partial-times", partial.clone(), None));
    let view = with_plan(&partial, None, |view, _| {
        culprit_plans::view::present_progress_plan_in(
            culprit_core::analysis::plan_presentation::PlanInput::from_view(view).portable(),
        )
    });
    partial
        .edit_portable(|plan| {
            plan.view = Some(view);
            Ok(())
        })
        .unwrap();
    cases.push(Case { name: "in-progress".into(), plan: partial, query: None });
    cases
}
