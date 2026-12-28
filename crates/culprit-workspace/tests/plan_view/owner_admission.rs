use culprit_portable_roster::engine_ids;
use culprit_workspace::ScanSource;
use std::sync::Arc;

use async_trait::async_trait;
use culprit_core::{LiveState, QueryProgress, SnapshotDraft as Snapshot};
use culprit_model::changes::{ChangeRequest, Period, PeriodData, PeriodStats, PlanPeriods, QueryPeriods};
use culprit_model::{
    Roster, ServerInfo,
    error::{Error, Result},
    identity::NativeIdentity,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
    workload::TimelineSource,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::{
    NewConnection, Provider, ProviderConstructionPolicy, ProviderOperationObservation, ProviderReads,
    ProviderRegistration, Workspace,
};

#[derive(Clone)]
struct PlanSource {
    first: Plan,
    second: Option<Plan>,
}

#[async_trait]
impl ScanSource for PlanSource {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(self.first.engine)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Err(Error::invalid("unexpected probe"))
    }
    async fn acquire(&self, connection: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        culprit_core::SnapshotAcquisition::from_snapshot(postgres_snapshot(connection, &self.first))
    }
}

#[async_trait]
impl ProviderReads for PlanSource {
    async fn query_progress(&self, session: &str, _: bool) -> Result<QueryProgress> {
        let mut reply = QueryProgress::unobserved(session, self.engine().id(), "2026-10-10T00:00:00Z".into());
        reply.running = Some(true);
        reply.plan = Some(self.first.clone());
        Ok(reply)
    }
    async fn period_stats(
        &self,
        baseline: &Period,
        recent: &Period,
        _: Option<&NativeIdentity>,
    ) -> Result<Option<PeriodData>> {
        let before = PeriodStats::measured(20.0, 40.0);
        let after = PeriodStats::measured(20.0, 400.0);
        Ok(Some(PeriodData {
            source: TimelineSource::IntervalHistory,
            baseline: baseline.clone(),
            recent: recent.clone(),
            baseline_total: before.clone(),
            recent_total: after.clone(),
            baseline_coverage: 1.0,
            recent_coverage: Some(1.0),
            recorded_until: None,
            queries: vec![QueryPeriods {
                query_id: "42".into(),
                text: self.first.statement.clone().unwrap(),
                baseline: Some(before.clone()),
                recent: Some(after.clone()),
                plans: vec![
                    PlanPeriods { id: "101".into(), baseline: Some(before), ..Default::default() },
                    PlanPeriods { id: "102".into(), recent: Some(after), ..Default::default() },
                ],
                ..Default::default()
            }],
            ..Default::default()
        }))
    }
    async fn stored_plan(&self, query: &str, plan: &str) -> Result<Option<Plan>> {
        assert_eq!(query, "42");
        match plan {
            "101" => Ok(Some(self.first.clone())),
            "102" => Ok(self.second.clone()),
            other => panic!("unexpected plan {other}"),
        }
    }
}

#[async_trait]
impl culprit_workspace::QuerySession for PlanSource {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Ok(self.first.clone())
    }
    async fn live(&self) -> Result<LiveState> {
        Err(Error::invalid("unexpected live call"))
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(Error::invalid("unexpected execution"))
    }
}

impl Provider for PlanSource {}

fn workspace(path: &std::path::Path, roster: Roster, provider: PlanSource, input: &str) -> Workspace {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = path.join(format!("ws-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
    let engine = provider.engine().id();
    let workspace =
        Workspace::create_in(&dir, Arc::new(roster), Arc::new(culprit_workspace::secrets::Memory::default()))
            .unwrap()
            .with_provider(
                engine.clone(),
                ProviderRegistration::new(
                    engine,
                    Arc::new(move |_, _| Ok(Box::new(provider.clone()))),
                    ProviderConstructionPolicy::DeferredNativeWork,
                    Vec::new(),
                )
                .unwrap(),
            )
            .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "sample".into(),
            input: input.into(),
            auth: Some(culprit_model::AuthKind::PASSWORD),
            password: Some("plan-source-fixture".into()),
            environment: culprit_model::Environment::Development,
            ..Default::default()
        })
        .unwrap();
    workspace
}

fn postgres_snapshot(connection: &str, plan: &Plan) -> Snapshot {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    snapshot.connection = connection.into();
    snapshot.identity = None;
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    query.plan = Some(plan.clone());
    snapshot
}

/// A simulated QUERY PLAN field passed to the same decoder that reads wire and live workload replies.
fn postgres_wire_plan(depth: usize) -> Plan {
    let branch = r#"{"Node Type":"Result","Total Cost":16,"Plan Rows":100,"Plans":["#.repeat(depth - 1);
    let leaf = r#"{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12,"Plan Rows":100}"#;
    let end = "]}".repeat(depth - 1);
    let wire = format!(r#"[{{"Plan":{branch}{leaf}{end}}}]"#);
    let wire = serde_json::from_str(&wire).unwrap();
    let parsed = culprit_postgres_portable::plan::from_value(
        &wire,
        culprit_model::plan::PlanKind::Estimated,
        Some("SELECT id FROM orders"),
        None,
    )
    .unwrap();
    let plan = Plan::new(parsed.plan).unwrap();
    assert_eq!(plan.depth(), depth);
    plan
}

#[tokio::test]
async fn postgres_wire_plans_keep_their_full_explain_and_progress_views() {
    for depth in [56, 57] {
        let dir = tempfile::tempdir().unwrap();
        let plan = postgres_wire_plan(depth);
        let scoped = workspace(
            dir.path(),
            culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap(),
            PlanSource { first: plan.clone(), second: None },
            "postgres://reader@sample.invalid/postgres",
        );
        let explained = scoped
            .execution()
            .explain(&scoped.connections().select("sample").unwrap(), "SELECT id FROM orders", ExplainMode::Estimated)
            .await
            .unwrap();
        assert_eq!(explained.depth(), depth);
        assert_eq!(
            serde_json::to_value(explained.view.as_ref().unwrap()).unwrap(),
            serde_json::to_value(crate::plan_view::inputs::plan_view(&plan, None)).unwrap()
        );
        let progress = scoped
            .execution()
            .query_progress(&scoped.connections().select("sample").unwrap(), "42", true)
            .await
            .unwrap()
            .plan
            .unwrap();
        assert_eq!(progress.depth(), depth);
        let mut saved = plan;
        let view = culprit_plans::view::present_progress_plan_in(crate::plan_boundary::portable_input(&saved));
        saved
            .edit_portable(|plan| {
                plan.view = Some(view);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            serde_json::to_value(progress.view.as_ref().unwrap()).unwrap(),
            serde_json::to_value(saved.view.as_ref().unwrap()).unwrap(),
        );
    }
}

#[tokio::test]
async fn postgres_workload_plans_survive_live_analysis_and_saved_snapshot_and_report_readers() {
    fn plan_at_depth(snapshot: &Snapshot, depth: usize) -> &Plan {
        snapshot
            .queries()
            .iter()
            .filter_map(|query| query.plan.as_ref())
            .find(|plan| plan.depth() == depth)
            .expect("the workload keeps its deep plan")
    }

    let depth = culprit_model::plan::MAX_PLAN_DEPTH;
    let dir = tempfile::tempdir().unwrap();
    let plan = postgres_wire_plan(depth);
    let full = workspace(
        dir.path(),
        culprit_portable_roster::builtin_roster(),
        PlanSource { first: plan.clone(), second: None },
        "postgres://reader@sample.invalid/postgres",
    );
    let report = full
        .scan("sample", &SnapshotOptions::default(), ProviderOperationObservation::unobserved())
        .await
        .unwrap()
        .into_result()
        .unwrap();
    plan_at_depth(&report.snapshot, depth);

    let postgres = Workspace::open_in(
        dir.path(),
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap()),
    );
    let snapshot_path = dir.path().join("snapshot.json");
    let report_path = dir.path().join("report.json");
    std::fs::write(&snapshot_path, serde_json::to_vec(&postgres_snapshot("sample", &plan)).unwrap()).unwrap();
    std::fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
    for path in [&snapshot_path, &report_path] {
        let bytes = std::fs::read(path).unwrap();
        let loaded = culprit_workspace::reports::load_snapshot(path).unwrap();
        plan_at_depth(&loaded, depth);
        let replayed = full.reports().analyze_file(path).unwrap();
        let narrow = postgres.reports().analyze_file(path).unwrap();
        assert_eq!(
            serde_json::to_vec(plan_at_depth(&replayed.snapshot, depth)).unwrap(),
            serde_json::to_vec(plan_at_depth(&narrow.snapshot, depth)).unwrap(),
            "{} with {depth} operators",
            path.display()
        );
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
}

#[test]
fn saved_plan_json_nesting_error_does_not_depend_on_the_roster() {
    use culprit_model::lookup_observer::observe_policy;

    let dir = tempfile::tempdir().unwrap();
    let plan = postgres_wire_plan(1);
    let mut snapshot = serde_json::to_value(postgres_snapshot("sample", &plan)).unwrap();
    let leaf = serde_json::to_value(&plan.root).unwrap();
    let mut root = leaf.clone();
    for id in 1..160 {
        let mut parent = leaf.clone();
        parent["id"] = id.into();
        parent["children"] = serde_json::json!([root]);
        root = parent;
    }
    snapshot["workload"]["queries"][0]["plan"]["root"] = root;
    let path = dir.path().join("over-budget.json");
    std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let errors = [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap(),
    ]
    .map(|roster| {
        let workspace = Workspace::open_in(dir.path(), Arc::new(roster));
        let (error, roster, native, profile) = observe_policy(|| workspace.reports().analyze_file(&path).unwrap_err());
        assert_eq!((roster, native, profile), (0, 0, 0));
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        serde_json::to_value(error).unwrap()
    });
    assert_eq!(errors[0], errors[1]);
}

/// What the timeline says about a statement whose plan changed from `first` to `second`, if the host has these engines.
async fn plan_change(roster: Roster, first: Plan, second: Option<Plan>) -> Result<culprit_core::Changes> {
    let dir = tempfile::tempdir().unwrap();
    let input = "mssql://reader@sample.invalid/culprit_demo";
    let workspace = workspace(dir.path(), roster, PlanSource { first, second }, input);
    let connections = workspace.connections();
    let connection = connections.select("sample").unwrap();
    let request = ChangeRequest { cloud: Some(false), ..Default::default() };
    Box::pin(workspace.timeline().changes(&connection, &request)).await
}
fn seek() -> Plan {
    crate::fixture_admission::parse_plan_fixture(include_str!("../plans/mssql-seek.sqlplan")).unwrap()
}
fn only_sql_server() -> Roster {
    culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap()
}

#[tokio::test]
async fn query_store_says_what_changed_between_two_plans() {
    let first = seek();
    let second = crate::fixture_admission::parse_plan_fixture(include_str!("../plans/mssql-scan.sqlplan")).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let result = plan_change(roster, first.clone(), Some(second.clone())).await.unwrap();
    let switch = result.queries[0].plan_switch.as_ref().unwrap();
    assert_eq!((switch.from.as_str(), switch.to.as_str()), ("101", "102"));
    assert_eq!(switch.from_label.as_deref(), first.hottest().map(|node| node.op.as_str()));
    assert_eq!(switch.to_label.as_deref(), second.hottest().map(|node| node.op.as_str()));
    assert_eq!(
        switch.what.as_deref(),
        Some("customers: Index Seek (ix_customers_email) → Index Scan (ix_customers_email)")
    );
}

#[tokio::test]
async fn query_store_refuses_a_pair_with_a_plan_of_an_engine_that_the_host_lacks() {
    let foreign = crate::fixture_admission::parse_native_plan_fixture(
        r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"customers","Plan Rows":1,"Total Cost":3}}]"#,
        engine_ids::YUGABYTE,
    )
    .unwrap();
    let expected = culprit_model::error::Error::from(only_sql_server().resolve(&engine_ids::YUGABYTE).unwrap_err());
    let refused = plan_change(only_sql_server(), seek(), Some(foreign)).await.unwrap_err();
    assert_eq!(serde_json::to_value(refused).unwrap(), serde_json::to_value(expected).unwrap());
}

/// Nobody has the second plan, which isn't the same as a pair that was refused.
#[tokio::test]
async fn query_store_names_the_switch_also_if_a_plan_is_missing() {
    let missing = plan_change(only_sql_server(), seek(), None).await.unwrap();
    let switch = missing.queries[0].plan_switch.as_ref().unwrap();
    assert_eq!((switch.from_label.as_ref(), switch.to_label.as_ref(), switch.what.as_ref()), (None, None, None));
}
