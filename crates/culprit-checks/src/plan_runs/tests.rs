use super::*;
use culprit_check_kit::test_support::{
    ScanFixture, plan_of,
    profile::{ID, PROFILE},
    step,
};
use culprit_model::{
    Profile,
    plan::{NoNativePlanFacts, NodeKind},
    profile::PlanProfile,
};
use culprit_plans::insights::PlanInput;

fn variant(id: &str, executions: f64, reads: Option<f64>) -> PlanVariant {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "executions": executions,
        "total_time_ms": executions * 2.0,
        "mean_time_ms": 2.0,
        "max_time_ms": 9.0,
        "logical_reads": reads,
    }))
    .unwrap()
}

/// What a statement of 1,000 runs, 5,000 reads and 3,000 rows says of its displayed plan.
fn context(shown: Option<&str>, variants: Vec<PlanVariant>) -> PlanRunContext {
    let fixture = ScanFixture::healthy()
        .query("q", "SELECT id FROM app.orders", |query| {
            (query.logical_reads, query.rows) = (Some(5_000.0), Some(3_000.0));
            query.plan_id = shown.map(Into::into);
            query.plans = variants;
        })
        .admit();
    query_run_context(&fixture.base().fields().workload.as_ref().unwrap().queries[0], ReadUnit::Pages)
}

/// The counters of the statement describe its only plan. With several, only the displayed plan's own do.
#[test]
fn a_plan_is_compared_with_its_own_runs() {
    let told = |shown, variants| {
        let context = context(shown, variants);
        (context.reads_per_execution, context.rows_handled_per_execution, context.times.map(|times| times.executions))
    };
    let two = || vec![variant("a", 400.0, Some(800.0)), variant("b", 600.0, None)];
    assert_eq!(told(None, Vec::new()), (Some(5.0), Some(3.0), Some(1_000.0)));
    assert_eq!(told(None, vec![variant("a", 1_000.0, None)]), (Some(5.0), Some(3.0), Some(1_000.0)));
    assert_eq!(told(Some("a"), vec![variant("a", 1_000.0, Some(2_000.0))]), (Some(2.0), Some(3.0), Some(1_000.0)));
    assert_eq!(told(Some("a"), two()), (Some(2.0), None, Some(400.0)));
    assert_eq!(told(Some("b"), two()), (None, None, Some(600.0)), "its reads weren't kept");
    assert_eq!(told(None, two()), (None, None, None), "nobody knows which plan is displayed");
    let idle = vec![variant("a", 0.0, Some(800.0)), variant("b", 1_000.0, None)];
    assert_eq!(told(Some("a"), idle).0, None);
}

/// Runs aren't cheap when a step reads its whole table, however small the plan says it is.
#[test]
fn a_whole_read_is_never_cheap() {
    static WEIGHS_PLANS: Profile =
        Profile { plan: &PlanProfile { plan_work_threshold: |_| Some(100.0), ..*PROFILE.plan }, ..PROFILE };
    let cheap = |kind| {
        let mut node = step(kind, 1.0);
        (node.self_cost, node.subtree_cost) = (1.0, 1.0);
        let mut plan = plan_of(ID, node, "app", "orders");
        plan.total_cost = 1.0;
        let scan = ScanFixture::of(&WEIGHS_PLANS).query("q", "SELECT id FROM app.orders", |_| {}).admit();
        let input = PlanInput::for_policy(&plan, scan.engine().plan_policy()).unwrap();
        runs_cheaply_with_context(input, &context(None, Vec::new()))
    };
    assert!(cheap(NodeKind::Seek));
    assert!(!cheap(NodeKind::Scan));
}

/// A plan belongs to a statement of the workload it was read with, not to an equal copy.
#[test]
fn a_plan_opens_only_with_its_own_row() {
    let plan = plan_of(ID, step(NodeKind::Seek, 1.0), "app", "orders");
    let fixture =
        ScanFixture::healthy().query("q", "SELECT id FROM app.orders", |query| query.plan = Some(plan)).admit();
    let queries = &fixture.native_queries::<NoNativePlanFacts>();
    let (engine, roster) = (fixture.engine(), fixture.roster());
    let view = |plan| PlanView::resolve(plan, roster).unwrap();
    let own = queries[0].plan.as_ref().unwrap();
    let other = own.clone();
    let opened = WorkloadPlan::open(view(own), queries, engine, roster, &queries[0]).unwrap();
    assert!(opened.matches(view(own)));
    assert!(!opened.matches(view(&other)));
    let copy = queries[0].clone();
    assert!(WorkloadPlan::open(view(copy.plan.as_ref().unwrap()), queries, engine, roster, &copy).is_none());
    assert!(WorkloadPlan::open(view(&other), queries, engine, roster, &queries[0]).is_none());
    let mut bare = queries.clone();
    bare[0].plan = None;
    assert!(WorkloadPlan::open(view(own), &bare, engine, roster, &bare[0]).is_none());
}
