//! Controlled reader/factory lifecycle only; these counters establish no native identity or cost proof.

use crate::QuerySession;
use culprit_mssql_portable::plan::{MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus};

use super::*;
use crate::{
    ConnectionSettings, NewConnection, Provider, ProviderConstructionPolicy, ProviderReadContext, ProviderReads,
    ProviderRegistration, Workspace,
};
use async_trait::async_trait;
use culprit_core::{LiveState, ProviderAcquisitionReport, SnapshotDraft as Snapshot, telemetry::*};
use culprit_model::{
    AuthKind, EngineId,
    error::{Error, ErrorCode, Result},
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_model::{
    ServerInfo,
    error_detail::CollectionStop,
    reports::provider_acquisition::{OriginalProbeResult, ProbeOutcome},
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::BuiltinPlanExt;
use culprit_portable_roster::engine_ids;
use culprit_protocol::provider_observation::ProviderReadKind;
use culprit_protocol::{
    CollectionTarget, ConnectionTestKind, NativeReadContext, SourceAdmissionRoute, SourcePartition, SourceShutdown,
    activity::MAX_ACTIVITY_FRAME_OBSERVATIONS,
};
use culprit_read::{ReadMetricsRecorder, ReadProgress, ReadTaskOutcome};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
/// The native task survives the probe future until the test releases and joins it.
#[derive(Default)]
struct ProbeWorker {
    release: Arc<tokio::sync::Notify>,
    task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ProbeWorker {
    fn start(&self) {
        let release = self.release.clone();
        let task = tokio::spawn(async move { release.notified().await });
        *self.task.lock().unwrap() = Some(task);
    }

    fn running(&self) -> bool {
        self.task.lock().unwrap().as_ref().is_some_and(|task| !task.is_finished())
    }

    async fn settle(&self) {
        let task = self.task.lock().unwrap().take().expect("probe started a native task");
        self.release.notify_one();
        task.await.unwrap();
    }
}

#[derive(Default)]
struct State {
    pending_probe: Option<ProbeWorker>,
    factories: AtomicUsize,
    probe_hosts: std::sync::Mutex<Vec<String>>,
    probe_database: Option<String>,
    hold_probe: bool,
    unconfirmed_probe: bool,
    release_probe: tokio::sync::Notify,
    mode: AtomicUsize,
    entered: tokio::sync::Notify,
    progress: std::sync::Mutex<Option<culprit_core::QueryProgress>>,
    live: std::sync::Mutex<Option<LiveState>>,
    live_database: Option<culprit_model::identity::DatabaseIdentity>,
    after_live: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    hold_progress: bool,
    release_progress: tokio::sync::Notify,
    fail_finalization: std::sync::Mutex<Option<std::path::PathBuf>>,
}
struct FixtureProvider {
    engine: EngineId,
    state: Arc<State>,
    context: ProviderReadContext,
}
fn failure() -> Error {
    Error::new(ErrorCode::QueryFailed, "private-original-error")
        .with_detail(culprit_model::error::ErrorDetail::CollectionStopped(CollectionStop::ByteLimit))
}
#[async_trait]
impl crate::ScanSource for FixtureProvider {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(self.engine)).unwrap()
    }
    fn source_shutdown(&self) -> SourceShutdown {
        let callback = self.state.after_live.lock().unwrap().take();
        if let Some(callback) = callback {
            callback();
        }
        if self.state.unconfirmed_probe
            || self.state.pending_probe.as_ref().is_some_and(ProbeWorker::running)
            || matches!(self.state.mode.load(Ordering::Acquire), 2 | 6)
        {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        }
    }
    async fn probe(&self) -> Result<ServerInfo> {
        let reader = self.context.reader(engine_ids::POSTGRES);
        reader.setup_included();
        let metrics = ReadMetricsRecorder::with_grammar(
            culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap().grammar(),
        );
        let template = metrics.begin("SELECT private_fixture_source");
        reader.checkpoint(1, metrics.snapshot().map(Into::into));
        if self.state.mode.load(Ordering::Acquire) == 4 {
            panic!("controlled fixture provider panic");
        }
        if let Some(worker) = &self.state.pending_probe {
            worker.start();
            self.state.entered.notify_one();
            std::future::pending::<()>().await;
        }
        let mode = self.state.mode.load(Ordering::Acquire);
        if self.state.hold_probe {
            self.state.entered.notify_one();
            self.state.release_probe.notified().await;
        }
        let failed = matches!(mode, 1 | 2);
        metrics.finish(
            template.as_deref(),
            std::time::Duration::from_millis(1),
            &ReadProgress::default(),
            &if failed { ReadTaskOutcome::stopped(CollectionStop::ByteLimit) } else { ReadTaskOutcome::default() },
        );
        reader.checkpoint(1, metrics.snapshot().map(Into::into));
        reader.finish(SourceShutdown::Quiescent);
        if failed {
            return Err(failure());
        }
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
        let mut server = snapshot.server;
        if let Some(database) = &self.state.probe_database {
            server.database.clone_from(database);
        }
        if mode >= 5 {
            server.engine = engine_ids::MYSQL;
            server.product = "Unowned server marker".into();
        }
        if mode == 7 {
            let path = self.state.fail_finalization.lock().unwrap().take().unwrap();
            std::fs::create_dir(path).unwrap();
        }
        Ok(server)
    }
    async fn acquire(&self, name: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        self.probe().await?;
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
        snapshot.connection = name.into();
        culprit_core::SnapshotAcquisition::from_snapshot(snapshot)
    }
}

#[async_trait]
impl ProviderReads for FixtureProvider {
    async fn query_progress(&self, _: &str, _: bool) -> Result<culprit_core::QueryProgress> {
        if self.state.hold_progress {
            self.state.entered.notify_one();
            self.state.release_progress.notified().await;
        }
        self.state.progress.lock().unwrap().clone().ok_or_else(|| Error::internal("no progress fixture"))
    }
    async fn recorded_changes_in(
        &self,
        _: &str,
        _engine: culprit_model::engine_access::EngineAccess,
    ) -> Result<Vec<culprit_core::ChangeEvent>> {
        if let Some(path) = self.state.fail_finalization.lock().unwrap().take() {
            std::fs::create_dir(path).unwrap();
        }
        Ok(vec![])
    }
}

#[async_trait]
impl QuerySession for FixtureProvider {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Err(Error::internal("unused"))
    }
    async fn live(&self) -> Result<LiveState> {
        self.state.live.lock().unwrap().clone().ok_or_else(|| Error::internal("no live fixture"))
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(Error::internal("unused"))
    }
}

#[async_trait]
impl Provider for FixtureProvider {
    async fn live_with_database(&self) -> Result<(LiveState, Option<culprit_model::identity::DatabaseIdentity>)> {
        Ok((self.live().await?, self.state.live_database.clone()))
    }
}
fn workspace(path: &std::path::Path, state: &Arc<State>, policy: ProviderConstructionPolicy) -> Workspace {
    workspace_for(path, state, policy, engine_ids::POSTGRES)
}

fn workspace_for(
    path: &std::path::Path,
    state: &Arc<State>,
    policy: ProviderConstructionPolicy,
    engine: EngineId,
) -> Workspace {
    let state = state.clone();
    let dir = path.join("workspace");
    Workspace::create_in(
        &dir,
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        Arc::new(crate::secrets::Memory::default()),
    )
    .unwrap()
    .with_provider(
        engine.clone(),
        ProviderRegistration::new(
            engine.clone(),
            Arc::new(move |spec, context| {
                state.probe_hosts.lock().unwrap().push(spec.host.clone());
                if state.progress.lock().unwrap().is_none() && state.live.lock().unwrap().is_none() {
                    assert!(context.is_observed(), "context reaches the factory before any provider method");
                }
                context.complete_reader_coverage();
                state.factories.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(FixtureProvider { engine: engine.clone(), state: state.clone(), context }))
            }),
            policy,
            vec![],
        )
        .unwrap(),
    )
    .unwrap()
}
fn input() -> NewConnection {
    NewConnection {
        name: "unsaved-display-label".into(),
        input: "postgres://reader@fixture.invalid/demo".into(),
        auth: Some(AuthKind::NONE),
        ..Default::default()
    }
}
fn saved(path: &std::path::Path, state: &Arc<State>) -> Workspace {
    let ws = workspace(path, state, ProviderConstructionPolicy::DeferredNativeWork);
    let mut new = input();
    new.name = "pilot".into();
    ws.connections().add(new).unwrap();
    ws
}

#[tokio::test]
async fn unsaved_probe_uses_one_actual_admission_without_inventing_a_saved_name() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = workspace(home.path(), &state, ProviderConstructionPolicy::DeferredNativeWork);
    let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let result = ws.connections().probe(crate::ProbeRequest::Draft(&input()), owner.operation().unwrap()).await;
    let attempt = owner.finish_call(result);
    assert!(attempt.acquisition().unwrap().is_valid());
    assert!(matches!(
        attempt.acquisition().unwrap().route.as_ref(),
        Some(SourceAdmissionRoute::UnsavedConnectionTest { .. })
    ));
    assert_eq!(attempt.acquisition().unwrap().native_disposition, ProviderReadDisposition::Quiescent);
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    assert!(ws.connections().list().unwrap().is_empty());
    assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
    assert!(project_probe_attempt(attempt).unwrap().require_connected().is_ok());
}

#[tokio::test]
async fn foreign_probe_payload_never_replaces_the_native_finalization_or_escapes() {
    let mut replies = Vec::new();
    for roster in [
        Arc::new(culprit_portable_roster::builtin_roster()),
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap()),
    ] {
        for mode in [5, 6, 7] {
            let home = tempfile::tempdir().unwrap();
            let state = Arc::new(State::default());
            state.mode.store(mode, Ordering::Release);
            let mut ws = workspace(home.path(), &state, ProviderConstructionPolicy::DeferredNativeWork);
            ws.roster = roster.clone();
            if mode == 7 {
                *state.fail_finalization.lock().unwrap() = Some(
                    culprit_admission::SourceAdmissionScope::unsaved()
                        .directory(&ws.collection_admission_path())
                        .join(".state.json.new"),
                );
            }
            let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
            let operation = owner.operation().unwrap();
            let result = ws.connections().probe(crate::ProbeRequest::Draft(&input()), operation).await;
            let acquisition = result.as_ref().unwrap().acquisition().unwrap().clone();
            let attempt = owner.finish_call(result);
            let finalization = attempt.finalization().unwrap().as_ref().err().cloned();
            assert!(acquisition.original_failure.is_none(), "native receipt records actual original success");
            assert_eq!(
                serde_json::to_value(attempt.acquisition().unwrap()).unwrap(),
                serde_json::to_value(acquisition).unwrap()
            );
            let reply = project_probe_attempt_in(attempt, ws.roster());
            let expected = culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source"));
            let observed = reply.map(|reply| {
                let wire = serde_json::to_string(&reply).unwrap();
                let connect_error = reply.require_connected().err().map(|error| error.message.clone());
                let (outcome, original) = match reply.outcome {
                    ProbeOutcome::Failed { error } => ("failed", Some(error.message)),
                    ProbeOutcome::NativeWorkUnconfirmed { original, .. } => ("unconfirmed", original_failure(original)),
                    ProbeOutcome::FinalizationFailed { original, .. } => ("finalization", original_failure(original)),
                    ProbeOutcome::Connected { .. } => ("connected", None),
                };
                (outcome, original, connect_error, wire.contains("Unowned server marker"))
            });
            let expected_outcome = match (mode, finalization.as_ref()) {
                (6, _) => "unconfirmed",
                (_, Some(_)) => "finalization",
                _ => "failed",
            };
            replies.push((
                observed.ok(),
                (
                    expected_outcome,
                    Some(expected.message.clone()),
                    Some(finalization.map_or(expected.message, |error| error.message)),
                    false,
                ),
            ));
            assert_eq!(state.factories.load(Ordering::SeqCst), 1);
            assert!(ws.connections().list().unwrap().is_empty());
        }
    }
    for (actual, expected) in replies {
        assert_eq!(actual, Some(expected));
    }
}

#[tokio::test]
async fn agent_and_workspace_progress_share_discard_and_structural_refusal_order() {
    use culprit_core::QueryProgress;
    use culprit_model::identity::DatabaseIdentity;
    use culprit_protocol::activity::SessionProgressContext;

    let state = Arc::new(State::default());
    let home = tempfile::tempdir().unwrap();
    let mut ws = saved(home.path(), &state);
    let at = "2026-01-01T12:00:01Z";
    let mut progress = QueryProgress::unobserved("42", engine_ids::POSTGRES, at.into());
    let (source, records) =
        crate::capture_fixtures::current_request_work::current_request_work_evidence_cases().remove(0);
    let (snapshot, result) = source.observation.current_request_work_result().unwrap();
    let [TelemetryRecord::Operational(observation)] = records.as_slice() else { panic!("native work fixture") };
    let work = CurrentRequestWorkSnapshot {
        source: source.source.clone(),
        context: result.read_context(&source, snapshot),
        coverage: snapshot.sources[0].clone(),
        result: result.clone(),
        observations: vec![observation.clone()],
    };
    progress.current_work_report =
        Some(Box::new(culprit_core::analysis::current_request_work::explain(&work, true).unwrap()));
    assert_ne!(progress.current_work_report.as_ref().unwrap().context.target.engine(), progress.engine);
    *state.progress.lock().unwrap() = Some(progress.clone());
    let direct = ws.execution().query_progress(&ws.connections().select("pilot").unwrap(), "42", true).await.unwrap();
    let agent = ws.agent_read("pilot").unwrap().query_progress("42").await.unwrap();
    assert_eq!(serde_json::to_vec(&direct).unwrap(), serde_json::to_vec(&agent).unwrap());
    assert!(agent.current_work_report.is_none());

    ws.roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap());
    let excluded =
        crate::fixture_admission::parse_plan_fixture(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#)
            .unwrap();
    let mut excluded = crate::fixture_admission::plan_with_owner(&excluded, engine_ids::MYSQL);
    excluded
        .edit_portable(|plan| {
            plan.raw = Some("unreadable excluded native text".into());
            Ok(())
        })
        .unwrap();
    progress.plan = Some(excluded);
    *state.progress.lock().unwrap() = Some(progress.clone());
    let direct = ws.execution().query_progress(&ws.connections().select("pilot").unwrap(), "42", true).await.unwrap();
    let agent = ws.agent_read("pilot").unwrap().query_progress("42").await.unwrap();
    assert_eq!(serde_json::to_vec(&direct).unwrap(), serde_json::to_vec(&agent).unwrap());
    assert!(agent.plan.is_none());

    progress.session_context = Some(Box::new(SessionProgressContext {
        source: "fixture".into(),
        context: NativeReadContext {
            target: DatabaseIdentity::server(engine_ids::POSTGRES, "demo", "fixture.invalid", 5432, None).into(),
            partition: SourcePartition::Target,
            observed_from: "2026-01-01T12:00:00Z".into(),
            observed_until: at.into(),
            database_writable: None,
        },
        observed_at: at.into(),
        session: "42".into(),
        database: "demo".into(),
    }));
    assert!(progress.session_context.as_ref().unwrap().is_valid());
    *state.progress.lock().unwrap() = Some(progress.clone());
    for roster in [
        culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap(),
        culprit_portable_roster::builtin_roster(),
    ] {
        ws.roster = Arc::new(roster);
        let direct =
            ws.execution().query_progress(&ws.connections().select("pilot").unwrap(), "42", true).await.unwrap_err();
        let agent = ws.agent_read("pilot").unwrap().query_progress("42").await.unwrap_err();
        assert_eq!(serde_json::to_vec(&direct).unwrap(), serde_json::to_vec(&agent).unwrap());
        assert_eq!(agent.message, culprit_model::t!("collection.invalid_source"));
        assert!(agent.hint.is_none());
    }

    progress.session_context = None;
    progress.plan = None;
    progress.session = "43".into();
    *state.progress.lock().unwrap() = Some(progress);
    let error =
        ws.execution().query_progress(&ws.connections().select("pilot").unwrap(), "42", true).await.unwrap_err();
    assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
}

#[tokio::test]
async fn progress_checks_a_kept_plan_before_presentation_or_optional_omission() {
    use crate::progress_presentation::PLAN_PRESENTATIONS;
    use culprit_core::QueryProgress;
    use culprit_model::EngineRefusal;

    let state = Arc::new(State::default());
    let home = tempfile::tempdir().unwrap();
    let mut ws = saved(home.path(), &state);
    let at = "2026-01-01T12:00:01Z";
    let mut progress = QueryProgress::unobserved("42", engine_ids::POSTGRES, at.into());
    progress.running = Some(true);
    let plan =
        crate::fixture_admission::parse_plan_fixture(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#)
            .unwrap();

    let mut foreign_child = plan.clone();
    let schema = MssqlCurrentTypeSchema::unavailable(at.into(), MssqlCurrentTypeSchemaStatus::Restricted);
    assert!(foreign_child.set_current_type_schema(Some(Box::new(schema))).is_err());
    assert!(foreign_child.native().is_none());

    use crate::fixture_admission::{plan_with_owner, unary_plan_fields};
    let nominal_depth = usize::from(culprit_model::engine_owners::MAX_OWNER_DEPTH - 3);
    let simple = Plan::new(unary_plan_fields(&plan, 4)).unwrap();
    // The operator cap leaves three levels for the enclosing values, but the
    // typed walk must still visit the leaf's relation and identifier.
    let at_nominal_limit = Plan::new(unary_plan_fields(&plan, nominal_depth)).unwrap();
    let shallow_foreign = plan_with_owner(&plan, engine_ids::MYSQL);
    let deep = Plan::new(unary_plan_fields(&shallow_foreign, nominal_depth + 1)).unwrap();
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap(),
    ] {
        ws.roster = Arc::new(roster);
        progress.plan = Some(simple.clone());
        *state.progress.lock().unwrap() = Some(progress.clone());
        PLAN_PRESENTATIONS.with(|count| count.set(0));
        let reply =
            ws.execution().query_progress(&ws.connections().select("pilot").unwrap(), "42", true).await.unwrap();
        assert!(reply.plan.unwrap().view.is_some());
        assert_eq!(PLAN_PRESENTATIONS.with(std::cell::Cell::get), 1);

        progress.plan = Some(shallow_foreign.clone());
        *state.progress.lock().unwrap() = Some(progress.clone());
        PLAN_PRESENTATIONS.with(|count| count.set(0));
        let reply =
            ws.execution().query_progress(&ws.connections().select("pilot").unwrap(), "42", true).await.unwrap();
        assert!(reply.plan.is_none(), "installing both engines cannot make a foreign plan part of this request");
        assert!(reply.nodes.is_empty() && reply.request_key.is_none());
        assert_eq!(PLAN_PRESENTATIONS.with(std::cell::Cell::get), 0);

        for (invalid, expected) in
            [(&at_nominal_limit, Error::from(EngineRefusal::DepthLimit)), (&deep, culprit_model::plan::too_deep())]
        {
            progress.plan = Some(invalid.clone());
            *state.progress.lock().unwrap() = Some(progress.clone());
            PLAN_PRESENTATIONS.with(|count| count.set(0));
            let reply = ws
                .execution()
                .query_progress(&ws.connections().select("pilot").unwrap(), "42", true)
                .await
                .unwrap_err();
            assert_eq!(PLAN_PRESENTATIONS.with(std::cell::Cell::get), 0);
            assert_eq!(serde_json::to_value(reply).unwrap(), serde_json::to_value(expected).unwrap());
        }

        // A conflicting session context must never hide an over-deep plan.
        progress.plan = Some(deep.clone());
        progress.session_context = Some(Box::new(culprit_protocol::activity::SessionProgressContext {
            source: "fixture".into(),
            context: NativeReadContext {
                target: culprit_model::identity::DatabaseIdentity::server(
                    engine_ids::POSTGRES,
                    "demo",
                    "fixture.invalid",
                    5432,
                    None,
                )
                .into(),
                partition: SourcePartition::Target,
                observed_from: "2026-01-01T12:00:00Z".into(),
                observed_until: at.into(),
                database_writable: None,
            },
            observed_at: at.into(),
            session: "42".into(),
            database: "demo".into(),
        }));
        assert!(progress.session_context.as_ref().unwrap().is_valid());
        *state.progress.lock().unwrap() = Some(progress.clone());
        PLAN_PRESENTATIONS.with(|count| count.set(0));
        let reply =
            ws.execution().query_progress(&ws.connections().select("pilot").unwrap(), "42", true).await.unwrap_err();
        assert_eq!(PLAN_PRESENTATIONS.with(std::cell::Cell::get), 0);
        assert_eq!(
            serde_json::to_value(reply).unwrap(),
            serde_json::to_value(culprit_model::plan::too_deep()).unwrap()
        );
        progress.session_context = None;
    }
}

#[tokio::test]
async fn live_provider_checks_the_census_row_cap_before_admitting_its_owner() {
    use crate::execution::CENSUS_PRESENTATIONS;

    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/session-census.sample.json")).unwrap();
    let mut census: ActivityCensusRead = serde_json::from_value(fixtures["mars"]["read"].clone()).unwrap();
    assert!(census.frame().is_ok());
    census.observations.resize(MAX_ACTIVITY_FRAME_OBSERVATIONS + 1, census.observations[0].clone());
    let live = LiveState {
        finished: Default::default(),
        taken_at: "2020-01-01T12:00:01Z".into(),
        activity_census: Some(Box::new(census)),
        session_census: None,
        sessions: vec![],
        waits: vec![],
        notes: vec![],
        session_actions: vec![],
        session_actions_note: None,
        session_action_route: None,
        blocking: None,
    };
    let state = Arc::new(State::default());
    let home = tempfile::tempdir().unwrap();
    let mut ws = saved(home.path(), &state);
    let structural = serde_json::to_value(CollectionStop::InvalidPage.error()).unwrap();
    *state.live.lock().unwrap() = Some(live);
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap(),
    ] {
        ws.roster = Arc::new(roster);
        CENSUS_PRESENTATIONS.with(|count| count.set(0));
        let error = ws.execution().live(&ws.connections().select("pilot").unwrap()).await.unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), structural);
        assert_eq!(CENSUS_PRESENTATIONS.with(std::cell::Cell::get), 0);
    }
}

thread_local! {
    static REPLACE_PRESENTED_PLAN: std::cell::RefCell<Option<Plan>> = const { std::cell::RefCell::new(None) };
}

pub(crate) fn progress_before_publication(mut progress: culprit_core::QueryProgress) -> culprit_core::QueryProgress {
    if let Some(plan) = REPLACE_PRESENTED_PLAN.with(|replacement| replacement.take()) {
        assert!(progress.plan.as_ref().is_some_and(|plan| plan.view.is_some()));
        progress.plan = Some(plan);
    }
    progress
}

#[tokio::test]
async fn bound_progress_refuses_a_foreign_owner_at_final_publication() {
    let state = Arc::new(State::default());
    let home = tempfile::tempdir().unwrap();
    let mut ws = saved(home.path(), &state);
    ws.roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap());
    let mut progress =
        culprit_core::QueryProgress::unobserved("42", engine_ids::POSTGRES, "2026-01-01T12:00:01Z".into());
    progress.running = Some(true);
    let plan =
        crate::fixture_admission::parse_plan_fixture(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#)
            .unwrap();
    progress.plan = Some(plan.clone());
    *state.progress.lock().unwrap() = Some(progress);
    let agent = ws.agent_read("pilot").unwrap();
    assert!(agent.query_progress("42").await.unwrap().plan.unwrap().view.is_some());

    let plan = crate::fixture_admission::plan_with_owner(&plan, engine_ids::MYSQL);
    REPLACE_PRESENTED_PLAN.with(|replacement| assert!(replacement.replace(Some(plan)).is_none()));
    let expected = Error::from(ws.roster.resolve(&engine_ids::MYSQL).unwrap_err());
    let reply = agent.query_progress("42").await.unwrap_err();
    assert_eq!(serde_json::to_value(reply).unwrap(), serde_json::to_value(expected).unwrap());
    assert_eq!(state.factories.load(Ordering::SeqCst), 2);
    REPLACE_PRESENTED_PLAN.with(|replacement| assert!(replacement.borrow().is_none()));
}

#[test]
fn a_mismatched_native_plan_cannot_be_constructed_for_publication() {
    let at = "2026-01-01T12:00:01Z";
    let mut plan =
        crate::fixture_admission::parse_plan_fixture(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#)
            .unwrap();
    let schema = MssqlCurrentTypeSchema::unavailable(at.into(), MssqlCurrentTypeSchemaStatus::Restricted);
    let before = serde_json::to_value(&plan).unwrap();
    assert!(plan.set_current_type_schema(Some(Box::new(schema))).is_err());
    assert_eq!(serde_json::to_value(&plan).unwrap(), before);
}

#[tokio::test]
async fn progress_rechecks_the_frozen_route_after_the_provider_finishes() {
    let state = Arc::new(State { hold_progress: true, ..Default::default() });
    let home = tempfile::tempdir().unwrap();
    let ws = saved(home.path(), &state);
    *state.progress.lock().unwrap() =
        Some(culprit_core::QueryProgress::unobserved("42", engine_ids::POSTGRES, "2026-01-01T12:00:01Z".into()));
    let replace = async {
        tokio::time::timeout(std::time::Duration::from_secs(5), state.entered.notified())
            .await
            .expect("provider progress read started");
        let mut replacement = input();
        replacement.name = "pilot".into();
        replacement.input = "postgres://reader@replacement.invalid/demo".into();
        let result = ws.connections().replace(replacement);
        state.release_progress.notify_one();
        result.unwrap();
    };
    let (connections, execution) = (ws.connections(), ws.execution());
    let shown = connections.select("pilot").unwrap();
    let (result, ()) = tokio::join!(execution.query_progress(&shown, "42", false), replace);
    let expected = culprit_protocol::SessionActionTarget::changed();
    assert_eq!(serde_json::to_vec(&result.unwrap_err()).unwrap(), serde_json::to_vec(&expected).unwrap());
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn agent_progress_refuses_a_grant_revoked_during_the_provider_read() {
    let state = Arc::new(State { hold_progress: true, ..Default::default() });
    let home = tempfile::tempdir().unwrap();
    let ws = saved(home.path(), &state);
    let agent = ws.agent_read("pilot").unwrap();
    *state.progress.lock().unwrap() =
        Some(culprit_core::QueryProgress::unobserved("42", engine_ids::POSTGRES, "2026-01-01T12:00:01Z".into()));
    let revoke = async {
        tokio::time::timeout(std::time::Duration::from_secs(5), state.entered.notified())
            .await
            .expect("provider progress read started");
        let result = ws.set_agent_access("pilot", crate::AgentAccess::Off);
        state.release_progress.notify_one();
        result.unwrap();
    };
    let (result, ()) = tokio::join!(agent.query_progress("42"), revoke);
    let expected = crate::store::connection_not_found("pilot");
    assert_eq!(serde_json::to_vec(&result.unwrap_err()).unwrap(), serde_json::to_vec(&expected).unwrap());
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
}

fn saved_dashboard_fixture(
    ws: &Workspace,
    connection: &str,
    report: &culprit_core::Report,
) -> (culprit_model::reports::dashboard::Dashboard, String) {
    crate::reports::save(&ws.reports().directory(connection).unwrap(), report).unwrap();
    let (board, binding) = ws
        .execution()
        .select_dashboard_for(
            &ws.connections().select(connection).unwrap(),
            crate::ReportTarget::Exact(&report.snapshot.id),
        )
        .unwrap();
    (board, binding.unwrap())
}

#[tokio::test]
async fn dashboard_checks_frame_structure_then_census_ownership() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/session-census.sample.json")).unwrap();
    let mut census: ActivityCensusRead = serde_json::from_value(fixtures["postgres-worker"]["read"].clone()).unwrap();
    let mut mssql: ActivityCensusRead = serde_json::from_value(fixtures["mars"]["read"].clone()).unwrap();
    let live = LiveState {
        finished: Default::default(),
        taken_at: "2020-01-01T12:00:01Z".into(),
        activity_census: Some(Box::new(census.clone())),
        session_census: None,
        sessions: vec![],
        waits: vec![],
        notes: vec![],
        session_actions: vec![],
        session_actions_note: None,
        session_action_route: None,
        blocking: None,
    };
    let state = Arc::new(State::default());
    let home = tempfile::tempdir().unwrap();
    let mut ws = saved(home.path(), &state);
    let report = serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();

    let mut input = input();
    input.name = "pilot".into();
    input.input = "postgres://reader@fixture.invalid:5432/db".into();
    ws.connections().replace(input).unwrap();
    let (dashboard, binding) = saved_dashboard_fixture(&ws, "pilot", &report);
    *state.live.lock().unwrap() = Some(live.clone());
    let control = ws.execution().dashboard_live("pilot", &dashboard.report_id, &binding).await.unwrap();
    assert!(control.error.is_none());
    assert!(control.live.unwrap().session_census.is_some());

    let mut foreign_member = census.clone();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut foreign_member.source.partition else {
        panic!("instance census");
    };
    member.engine = engine_ids::MSSQL;
    let mut foreign_lock = census.clone();
    let row = &mut foreign_lock.observations[0];
    let native = culprit_mssql::activity::locks::MssqlBlockingSessionPoint {
        observed_at: "2020-01-01T12:00:00.5Z".into(),
        waiter: row.key.clone(),
        owners: vec![],
    };
    row.wait.as_mut().unwrap().resources = Some(vec![culprit_core::LockWait {
        session: row.key.session.id.clone(),
        native: Some(Box::new(
            culprit_mssql::activity::locks::MssqlActivityLock::BlockingSession(Box::new(native)).into(),
        )),
        ..Default::default()
    }]);
    assert!(row.is_valid(), "the lock fits the row, while its source owns a different engine");

    census.observations[0] = mssql.observations[0].clone();
    mssql.observations.truncate(1);
    let frame_error = mssql.frame().err().unwrap();
    let owner_error = Error::from(culprit_model::EngineRefusal::InvalidSource);
    assert_ne!(serde_json::to_value(&frame_error).unwrap(), serde_json::to_value(&owner_error).unwrap());
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap(),
    ] {
        ws.roster = Arc::new(roster);
        for (mut census, truncated, expected) in [
            (mssql.clone(), false, &frame_error),
            (census.clone(), false, &owner_error),
            (foreign_member.clone(), false, &owner_error),
            (foreign_member.clone(), true, &frame_error),
            (foreign_lock.clone(), false, &owner_error),
            (foreign_lock.clone(), true, &frame_error),
        ] {
            if truncated {
                census.observations.pop();
            }
            *state.live.lock().unwrap() = Some(LiveState {
                finished: Default::default(),
                activity_census: Some(Box::new(census)),
                ..live.clone()
            });
            let reply = ws.execution().dashboard_live("pilot", &dashboard.report_id, &binding).await.unwrap();
            assert!(reply.live.is_none());
            assert_eq!(serde_json::to_value(reply.error.unwrap()).unwrap(), serde_json::to_value(expected).unwrap());
        }
    }
}

#[tokio::test]
async fn dashboard_refuses_an_unsaved_report_before_opening_a_provider() {
    let state = Arc::new(State::default());
    let home = tempfile::tempdir().unwrap();
    let mut ws = saved(home.path(), &state);
    let report: culprit_core::Report =
        serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
    let expected = crate::reporting::no_saved_report_id("pilot", &report.snapshot.id);
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap(),
    ] {
        ws.roster = Arc::new(roster);
        let Err(error) = ws.execution().select_dashboard_for(
            &ws.connections().select("pilot").unwrap(),
            crate::ReportTarget::Exact(&report.snapshot.id),
        ) else {
            panic!("a dashboard without a saved report got a live binding");
        };
        assert!(ws.execution().dashboard_live("pilot", &report.snapshot.id, "unissued").await.is_err());
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(&expected).unwrap());
        assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn dashboard_presents_yugabyte_census_with_its_postgres_format() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/session-census.sample.json")).unwrap();
    let mut census: ActivityCensusRead = serde_json::from_value(fixtures["postgres-worker"]["read"].clone()).unwrap();
    let CollectionTarget::Database(target) = &mut census.source.target else { panic!("database census") };
    target.engine = engine_ids::YUGABYTE;
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut census.source.partition else {
        panic!("instance census");
    };
    member.engine = engine_ids::YUGABYTE;

    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let mut ws =
        workspace_for(home.path(), &state, ProviderConstructionPolicy::DeferredNativeWork, engine_ids::YUGABYTE);
    ws.roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::YUGABYTE]).unwrap());
    ws.connections()
        .add(NewConnection {
            name: "pilot".into(),
            input: "yugabyte://reader@fixture.invalid:5432/db".into(),
            engine: Some(engine_ids::YUGABYTE),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let report = serde_json::from_str(include_str!("../../../../fixtures/yugabyte-demo.report.json")).unwrap();
    let (dashboard, binding) = saved_dashboard_fixture(&ws, "pilot", &report);
    *state.live.lock().unwrap() = Some(LiveState {
        finished: Default::default(),
        taken_at: "2020-01-01T12:00:01Z".into(),
        activity_census: Some(Box::new(census)),
        session_census: None,
        sessions: vec![],
        waits: vec![],
        notes: vec![],
        session_actions: vec![],
        session_actions_note: None,
        session_action_route: None,
        blocking: None,
    });
    let reply = ws.execution().dashboard_live("pilot", &dashboard.report_id, &binding).await.unwrap();
    assert!(reply.error.is_none(), "{:?}", reply.error);
    let census = reply.live.unwrap().session_census.unwrap();
    assert_eq!(census.context.target.database().unwrap().database, "db");
    assert_eq!(census.observed_sessions, 3);
}

#[tokio::test]
async fn dashboard_census_can_qualify_a_session_only_from_the_saved_database_endpoint() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/session-census.sample.json")).unwrap();
    let read: ActivityCensusRead = serde_json::from_value(fixtures["postgres-worker"]["read"].clone()).unwrap();
    let key = &read.observations[0].key;
    let state = Arc::new(State::default());
    let home = tempfile::tempdir().unwrap();
    let ws = saved(home.path(), &state);
    let id = ws
        .roster
        .require(&engine_ids::POSTGRES)
        .unwrap()
        .spec()
        .live_session_id(&key.session.id, &key.session.generation);
    let session: culprit_protocol::Session = serde_json::from_value(serde_json::json!({
        "id": id, "state": "active", "activity_key": key,
    }))
    .unwrap();
    let report = serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();

    for (endpoint, matches_route) in [
        ("fixture.invalid:5432/db", true),
        ("fixture.invalid:5432", true),
        ("fixture.invalid:5432/another-db", false),
        ("elsewhere.invalid:5432/db", false),
    ] {
        let mut connection = input();
        connection.name = "pilot".into();
        connection.input = format!("postgres://reader@{endpoint}").into();
        ws.connections().replace(connection).unwrap();
        *state.live.lock().unwrap() = Some(LiveState {
            finished: Default::default(),
            taken_at: "2020-01-01T12:00:01Z".into(),
            activity_census: Some(Box::new(read.clone())),
            session_census: None,
            sessions: vec![session.clone()],
            waits: vec![],
            notes: vec![],
            session_actions: vec![],
            session_actions_note: None,
            session_action_route: None,
            blocking: None,
        });
        let (dashboard, binding) = saved_dashboard_fixture(&ws, "pilot", &report);
        let result = ws.execution().dashboard_live("pilot", &dashboard.report_id, &binding).await.unwrap();
        if matches_route {
            assert_eq!(result.live.unwrap().sessions[0].progress_eligible, Some(true));
        } else {
            assert!(result.live.is_none());
            assert_eq!(result.error.unwrap().message, culprit_model::t!("collection.invalid_source"));
        }
    }
}

#[tokio::test]
async fn live_census_uses_the_native_database_identity_for_sql_server() {
    use culprit_model::identity::DatabaseIdentity;

    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/session-census.sample.json")).unwrap();
    for (native_host, census_host, census_database, admitted) in [
        ("fixture.invalid", "fixture.invalid", "Orders", true),
        ("fixture.invalid", "fixture.invalid", "orders", false),
        ("fixture.invalid", "elsewhere.invalid", "Orders", false),
        ("elsewhere.invalid", "elsewhere.invalid", "Orders", false),
    ] {
        let native = DatabaseIdentity::server(engine_ids::MSSQL, "Orders", native_host, 1433, None);
        let mut census: ActivityCensusRead = serde_json::from_value(fixtures["mars"]["read"].clone()).unwrap();
        census.source.target =
            DatabaseIdentity::server(engine_ids::MSSQL, census_database, census_host, 1433, None).into();
        for row in &mut census.observations {
            row.database = Some(census_database.into());
        }
        assert!(census.live_frame().is_ok());
        let state = Arc::new(State { live_database: Some(native), ..Default::default() });
        *state.live.lock().unwrap() = Some(LiveState {
            finished: Default::default(),
            taken_at: "2020-01-01T12:00:01Z".into(),
            activity_census: Some(Box::new(census)),
            session_census: None,
            sessions: vec![],
            waits: vec![],
            notes: vec![],
            session_actions: vec![],
            session_actions_note: None,
            session_action_route: None,
            blocking: None,
        });
        let home = tempfile::tempdir().unwrap();
        let mut ws =
            workspace_for(home.path(), &state, ProviderConstructionPolicy::DeferredNativeWork, engine_ids::MSSQL);
        ws.connections()
            .add(NewConnection {
                name: "pilot".into(),
                input: "Server=fixture.invalid,1433;Database=orders".into(),
                engine: Some(engine_ids::MSSQL),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
        for roster in [
            culprit_portable_roster::builtin_roster(),
            culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap(),
        ] {
            ws.roster = Arc::new(roster);
            let reply = ws.execution().live(&ws.connections().select("pilot").unwrap()).await;
            if admitted {
                let context = reply.unwrap().into_live().session_census.unwrap().context;
                assert_eq!(context.target.database().unwrap().database, "Orders");
            } else {
                let expected = Error::from(culprit_model::EngineRefusal::InvalidSource);
                assert_eq!(serde_json::to_value(reply.unwrap_err()).unwrap(), serde_json::to_value(expected).unwrap());
            }
        }
    }
}

#[tokio::test]
async fn dashboard_rechecks_the_route_after_live_provider_finalization() {
    let state = Arc::new(State::default());
    let home = tempfile::tempdir().unwrap();
    let ws = Arc::new(saved(home.path(), &state));
    let report = serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
    let (dashboard, binding) = saved_dashboard_fixture(&ws, "pilot", &report);
    *state.live.lock().unwrap() = Some(LiveState {
        finished: Default::default(),
        taken_at: "2020-01-01T12:00:01Z".into(),
        activity_census: None,
        session_census: None,
        sessions: vec![],
        waits: vec![],
        notes: vec!["original live receipt".into()],
        session_actions: vec![],
        session_actions_note: None,
        session_action_route: None,
        blocking: None,
    });
    let control = ws.execution().dashboard_live("pilot", &dashboard.report_id, &binding).await.unwrap();
    assert_eq!(control.live.unwrap().notes, ["original live receipt"]);
    let writer = ws.clone();
    *state.after_live.lock().unwrap() = Some(Box::new(move || {
        let mut replacement = input();
        replacement.name = "pilot".into();
        replacement.input = "postgres://reader@replacement.invalid/demo".into();
        writer.connections().replace(replacement).unwrap();
    }));
    let error = ws.execution().dashboard_live("pilot", &dashboard.report_id, &binding).await.unwrap_err();
    assert_eq!(
        serde_json::to_value(error).unwrap(),
        serde_json::to_value(culprit_protocol::SessionActionTarget::changed()).unwrap(),
    );
    assert!(state.after_live.lock().unwrap().is_none());
    assert_eq!(state.factories.load(Ordering::SeqCst), 2);
}

fn original_failure(original: OriginalProbeResult) -> Option<String> {
    match original {
        OriginalProbeResult::Failed { error } => Some(error.message),
        _ => None,
    }
}

#[test]
fn connected_probe_advice_is_presented_even_when_finalization_fails() {
    let report: culprit_core::Report =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo-staging.report.json")).unwrap();
    let server = report.snapshot.server;
    let roster = culprit_portable_roster::builtin_roster();
    let excluded = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
    let original = OriginalProbeResult::Connected { server: server.clone() };
    let failed = ProbeOutcome::FinalizationFailed { original, error: failure() };
    for (outcome, path) in
        [(ProbeOutcome::Connected { server }, "/outcome/server"), (failed, "/outcome/original/server")]
    {
        let attempt = ObservedProbeAttempt {
            outcome,
            acquisition: ProviderAcquisitionReport::Unavailable { reason: "fixture".into() },
        };
        let presented = present_probe_attempt(&attempt, &roster).unwrap();
        let server = presented.pointer(path).unwrap();
        let missing =
            server["missing"].as_array().unwrap().iter().find(|item| item["capability"] == "query-store").unwrap();
        assert_eq!(
            missing["action"]["sql"],
            "ALTER DATABASE CURRENT SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE);"
        );
        assert!(present_probe_attempt(&attempt, &excluded).is_err());
    }
}

#[tokio::test]
async fn scoped_probe_keeps_the_legacy_server_and_refuses_an_excluded_reply() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = workspace(home.path(), &state, ProviderConstructionPolicy::DeferredNativeWork);

    let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let result = ws.connections().probe(crate::ProbeRequest::Draft(&input()), owner.operation().unwrap()).await;
    let legacy = project_probe_attempt(owner.finish_call(result)).unwrap();

    let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let result = ws.connections().probe(crate::ProbeRequest::Draft(&input()), owner.operation().unwrap()).await;
    let scoped = project_probe_attempt_in(owner.finish_call(result), ws.roster()).unwrap();
    assert_eq!(
        serde_json::to_vec(scoped.require_connected().unwrap()).unwrap(),
        serde_json::to_vec(legacy.require_connected().unwrap()).unwrap()
    );
    assert_eq!(state.factories.load(Ordering::SeqCst), 2);

    let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let result = ws.connections().probe(crate::ProbeRequest::Draft(&input()), owner.operation().unwrap()).await;
    let excluded = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
    let error = project_probe_attempt_in(owner.finish_call(result), &excluded).unwrap_err();
    assert_eq!(error.message, "Can't tell which database engine this is");
    assert_eq!(error.hint.as_deref(), Some("postgres"));
}
#[tokio::test]
async fn unverified_factory_is_refused_before_it_can_start_work_and_leaves_a_not_started_result() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = workspace(home.path(), &state, ProviderConstructionPolicy::Unverified);
    let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let result = ws.connections().probe(crate::ProbeRequest::Draft(&input()), owner.operation().unwrap()).await;
    let attempt = owner.finish_call(result);
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert_eq!(attempt.acquisition().unwrap().native_disposition, ProviderReadDisposition::NotStarted);
    assert_eq!(
        attempt.original().expect("materialized original result").as_ref().unwrap_err().code,
        ErrorCode::Unsupported
    );
    assert!(attempt.finalization().unwrap().is_ok());
    assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
}
#[tokio::test]
async fn original_error_detail_survives_a_distinct_actual_unconfirmed_finalization() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    state.mode.store(2, Ordering::Release);
    let ws = saved(home.path(), &state);
    let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let result = ws.connections().probe(crate::ProbeRequest::Saved("pilot"), owner.operation().unwrap()).await;
    let attempt = owner.finish_call(result);
    assert_eq!(
        serde_json::to_value(attempt.original().expect("materialized original result").as_ref().unwrap_err()).unwrap(),
        serde_json::to_value(failure()).unwrap()
    );
    assert_eq!(
        CollectionStop::from_error(attempt.finalization().unwrap().as_ref().unwrap_err()),
        CollectionStop::CancellationUnconfirmed
    );
    let projected = project_probe_attempt(attempt).unwrap();
    assert!(projected.require_connected().is_err());
    assert!(matches!(
        projected.outcome,
        ProbeOutcome::NativeWorkUnconfirmed { original: OriginalProbeResult::Failed { .. }, .. }
    ));
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
}
#[tokio::test]
async fn canceled_probe_keeps_its_exact_owner_and_cannot_admit_a_replacement_factory() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State { pending_probe: Some(ProbeWorker::default()), ..Default::default() });
    let worker = state.pending_probe.as_ref().unwrap();
    let ws = saved(home.path(), &state);
    let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let connections = ws.connections();
    let mut work = Box::pin(connections.probe(crate::ProbeRequest::Saved("pilot"), owner.operation().unwrap()));
    tokio::select! {_ = state.entered.notified()=>(),_=&mut work=>panic!("pending original probe")};
    drop(work);
    assert!(worker.running());
    let attempt = owner.finish_call::<ServerInfo>(Err(CollectionStop::Cancelled.error()));
    assert_eq!(attempt.acquisition().unwrap().native_disposition, ProviderReadDisposition::Unconfirmed);
    let replacement = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let result = ws.connections().probe(crate::ProbeRequest::Saved("pilot"), replacement.operation().unwrap()).await;
    assert!(replacement.finish_call(result).into_result().is_err());
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
    worker.settle().await;
    assert!(!worker.running());
    // A later worker exit cannot rewrite the recorded disposition or clear the admission journal.
    assert_eq!(attempt.acquisition().unwrap().native_disposition, ProviderReadDisposition::Unconfirmed);
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
}
#[tokio::test]
async fn doctor_does_not_publish_a_server_from_a_replaced_or_removed_route() {
    for unconfirmed in [false, true] {
        for change in ["none", "rename", "delete", "reassign", "replace"] {
            let state = Arc::new(State {
                hold_probe: true,
                unconfirmed_probe: unconfirmed,
                probe_database: Some("observed-label".into()),
                ..Default::default()
            });
            let home = tempfile::tempdir().unwrap();
            let ws = saved(home.path(), &state);
            let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
            let connections = ws.connections();
            let mut probe = Box::pin(connections.probe_with_metadata("pilot", owner.operation().unwrap()));
            tokio::select! {
                entered = tokio::time::timeout(std::time::Duration::from_secs(5), state.entered.notified()) => entered.unwrap(),
                _ = &mut probe => panic!("the original provider must start"),
            }
            let replacement = NewConnection {
                name: "pilot".into(),
                input: "postgres://reader@replacement.invalid/demo".into(),
                ..input()
            };
            match change {
                "none" => (),
                "rename" => {
                    ws.connections().rename("pilot", "original").unwrap();
                }
                "delete" => ws.connections().remove("pilot").unwrap().report_retirement.unwrap(),
                "reassign" => {
                    ws.connections().rename("pilot", "original").unwrap();
                    ws.connections().add(replacement).unwrap();
                }
                "replace" => {
                    ws.connections().replace(replacement).unwrap();
                }
                _ => unreachable!(),
            }
            state.release_probe.notify_one();
            let (_, call) = probe.await.unwrap();
            if change != "none" {
                assert!(call.acquisition().is_none());
                // A stale successful provider value must never reach even a caller-supplied projection.
                let call =
                    call.map(|server| panic!("a withheld server reached the public projection: {}", server.database));
                let attempt = owner.finish_call::<()>(Ok(call));
                assert!(attempt.original().is_none());
                assert!(attempt.acquisition().is_none());
                assert!(attempt.finalization().is_none());
                let error = attempt.into_parts().unwrap_err();
                let expected = crate::store::connection_not_found("pilot");
                assert_eq!(serde_json::to_value(&error).unwrap(), serde_json::to_value(expected).unwrap());
                assert_eq!(ws.collection_admission_status().await.unwrap().source_quiescence_required, unconfirmed);
                assert_eq!(state.factories.load(Ordering::SeqCst), 1);
                assert_eq!(*state.probe_hosts.lock().unwrap(), ["fixture.invalid"]);
                continue;
            }
            let attempt = owner.finish_call(Ok(call));
            let disposition =
                if unconfirmed { ProviderReadDisposition::Unconfirmed } else { ProviderReadDisposition::Quiescent };
            assert_eq!(attempt.acquisition().unwrap().native_disposition, disposition);
            let finalization = attempt.finalization().unwrap().as_ref().err().cloned();
            assert_eq!(finalization.is_some(), unconfirmed);
            let reply = project_probe_attempt_in(attempt, ws.roster());
            if let Some(error) = finalization {
                assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
                assert_eq!(
                    serde_json::to_value(reply.unwrap().require_connected().unwrap_err()).unwrap(),
                    serde_json::to_value(error).unwrap()
                );
            } else {
                assert_eq!(reply.unwrap().require_connected().unwrap().database, "observed-label");
            }
            assert_eq!(state.factories.load(Ordering::SeqCst), 1);
            assert_eq!(*state.probe_hosts.lock().unwrap(), ["fixture.invalid"]);
        }
    }
}

#[tokio::test]
async fn draft_and_doctor_publish_the_same_server_label_for_a_different_requested_database() {
    let mut replies = Vec::new();
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap(),
    ] {
        let state = Arc::new(State { probe_database: Some("observed-label".into()), ..Default::default() });
        let home = tempfile::tempdir().unwrap();
        let mut ws = saved(home.path(), &state);
        ws.roster = Arc::new(roster);
        let draft_read = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
        let draft_call =
            ws.connections().probe(crate::ProbeRequest::Draft(&input()), draft_read.operation().unwrap()).await;
        let draft = project_probe_attempt_in(draft_read.finish_call(draft_call), ws.roster()).unwrap();
        let doctor_read = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
        let (info, doctor_call) =
            ws.connections().probe_with_metadata("pilot", doctor_read.operation().unwrap()).await.unwrap();
        let doctor = project_probe_attempt_in(doctor_read.finish_call(Ok(doctor_call)), ws.roster()).unwrap();
        assert_eq!(info.database.as_deref(), Some("demo"));
        assert_eq!(draft.require_connected().unwrap().database, "observed-label");
        assert_eq!(doctor.require_connected().unwrap().database, "observed-label");
        replies.push((
            serde_json::to_vec(draft.require_connected().unwrap()).unwrap(),
            serde_json::to_vec(doctor.require_connected().unwrap()).unwrap(),
        ));
        assert_eq!(state.factories.load(Ordering::SeqCst), 2);
    }
    assert_eq!(replies[0], replies[1]);
    assert_eq!(replies[0].0, replies[0].1);
}

#[tokio::test]
async fn doctor_checks_the_observation_kind_before_reading_the_saved_row_or_tls() {
    let state = Arc::new(State::default());
    let home = tempfile::tempdir().unwrap();
    let mut ws = saved(home.path(), &state);
    ws.roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap());
    let scan = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
    let expected = scan.operation().unwrap().require_kind(ProviderReadKind::Probe).unwrap_err();
    for alias in ["pilot", "missing"] {
        let scan = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
        let error = ws.connections().probe_with_metadata(alias, scan.operation().unwrap()).await.err().unwrap();
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(&expected).unwrap());
    }
    std::fs::write(ws.paths().connections_file(), b"[invalid").unwrap();
    let scan = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
    let error = ws.connections().probe_with_metadata("pilot", scan.operation().unwrap()).await.err().unwrap();
    assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(&expected).unwrap());
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn settings_test_hides_a_connection_replaced_during_the_probe() {
    let home = tempfile::tempdir().unwrap();
    let state =
        Arc::new(State { hold_probe: true, probe_database: Some("observed-label".into()), ..Default::default() });
    let ws = saved(home.path(), &state);
    let settings = ConnectionSettings {
        environment: culprit_model::Environment::Local,
        security: Some(ws.connections().get("pilot").unwrap().security.unwrap().settings),
    };
    let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let connections = ws.connections();
    let mut probe = Box::pin(
        connections
            .probe(crate::ProbeRequest::Settings { name: "pilot", settings: &settings }, owner.operation().unwrap()),
    );
    tokio::select! {
        entered = tokio::time::timeout(std::time::Duration::from_secs(5), state.entered.notified()) => entered.unwrap(),
        _ = &mut probe => panic!("the original Settings Test must start"),
    }
    ws.connections()
        .replace(NewConnection {
            name: "pilot".into(),
            input: "postgres://reader@replacement.invalid/demo".into(),
            ..input()
        })
        .unwrap();
    state.release_probe.notify_one();
    let attempt = owner.finish_call(probe.await);
    assert!(attempt.acquisition().is_none());
    let error = project_probe_attempt_in(attempt, ws.roster()).unwrap_err();
    assert_eq!(
        serde_json::to_value(&error).unwrap(),
        serde_json::to_value(crate::store::connection_not_found("pilot")).unwrap(),
    );
    assert!(!serde_json::to_string(&error).unwrap().contains("observed-label"));
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    assert_eq!(*state.probe_hosts.lock().unwrap(), ["fixture.invalid"]);
}

#[tokio::test]
async fn settings_test_validates_the_observation_before_capturing_the_saved_row() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = saved(home.path(), &state);
    let settings = ConnectionSettings { environment: culprit_model::Environment::Local, security: None };
    let selected = Arc::new(AtomicUsize::new(0));
    let counter = selected.clone();
    crate::connection::route_change_test::change_once(move || {
        counter.fetch_add(1, Ordering::SeqCst);
    });
    let owner = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
    let operation = owner.operation().unwrap();
    let expected = operation.require_kind(ProviderReadKind::Probe).unwrap_err();
    let actual = ws
        .connections()
        .probe(crate::ProbeRequest::Settings { name: "pilot", settings: &settings }, operation)
        .await
        .err()
        .unwrap();
    assert_eq!(serde_json::to_value(actual).unwrap(), serde_json::to_value(expected).unwrap());
    assert_eq!(selected.load(Ordering::SeqCst), 0);
    crate::connection::route_change_test::after_snapshot();
    assert_eq!(selected.load(Ordering::SeqCst), 1);
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn settings_and_ssh_tests_preserve_the_saved_route_kind_under_the_same_gate() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = saved(home.path(), &state);
    for test in [ConnectionTestKind::Settings, ConnectionTestKind::Ssh] {
        let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
        let settings = ConnectionSettings {
            environment: culprit_model::Environment::Local,
            security: Some(ws.connections().get("pilot").unwrap().security.unwrap().settings),
        };
        let result = match test {
            ConnectionTestKind::Settings => {
                ws.connections()
                    .probe(
                        crate::ProbeRequest::Settings { name: "pilot", settings: &settings },
                        owner.operation().unwrap(),
                    )
                    .await
            }
            ConnectionTestKind::Ssh => {
                ws.connections()
                    .probe(crate::ProbeRequest::Ssh { name: "pilot", ssh: None }, owner.operation().unwrap())
                    .await
            }
        };
        let attempt = owner.finish_call(result);
        assert_eq!(
            attempt.acquisition().unwrap().route,
            Some(SourceAdmissionRoute::SavedConnectionTest { name: "pilot".into(), test })
        );
        assert!(attempt.into_result().is_ok());
        assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
    }
    assert_eq!(state.factories.load(Ordering::SeqCst), 2);
}
#[tokio::test]
async fn saved_and_shared_scans_reread_the_current_accounting_without_the_source() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = saved(home.path(), &state);
    let owner = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
    let result = ws.scan("pilot", &SnapshotOptions::default(), owner.operation().unwrap()).await;
    let attempt = owner.finish_call(result);
    let expected = attempt.acquisition().unwrap().clone();
    let report = attempt.into_result().unwrap();
    assert!(matches!(report.sections.provider_acquisition(), Some(ProviderAcquisitionReport::Available { .. })));
    let displayed = serde_json::to_value(crate::reports::display(&report)).unwrap();
    assert_eq!(
        *crate::reports::displayed_detail(&displayed, "shared", "provider_acquisition").unwrap(),
        serde_json::to_value(report.sections.provider_acquisition()).unwrap()
    );
    assert!(displayed.get("evidence").is_none(), "display keeps the curated report without replay bodies");
    let saved = ws.reports().latest("pilot", Default::default()).unwrap().unwrap();
    assert_eq!(saved.snapshot.provider_acquisition(), Some(&expected));
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    let shared =
        culprit_core::redact::redact_snapshot_in(&crate::fixture_admission::admit_snapshot(&saved.snapshot)).unwrap();
    assert_eq!(shared.provider_acquisition(), Some(&expected));
}

#[tokio::test]
async fn a_damaged_latest_summary_is_named_in_the_list_and_the_next_scan_replaces_it() {
    let home = tempfile::tempdir().unwrap();
    let ws = saved(home.path(), &Arc::new(State::default()));
    let scan = async || {
        let owner = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
        let result = ws.scan("pilot", &SnapshotOptions::default(), owner.operation().unwrap()).await;
        owner.finish_call(result).into_result().unwrap()
    };
    let noted =
        |report: &culprit_core::Report| report.snapshot.notes.iter().any(|note| note.collector == "previous-scan");
    let first = scan().await;
    assert!(!noted(&first));
    let latest = ws.reports().directory("pilot").unwrap().join("latest.json");
    std::fs::write(&latest, "{").unwrap();
    let row = ws.connections().get("pilot").unwrap();
    assert!(row.last_report.is_none());
    assert!(row.last_report_error.unwrap().contains(&latest.display().to_string()));
    assert!(ws.reports().latest_snapshot("pilot").is_err());

    let report = scan().await;
    assert!(noted(&report));
    let row = ws.connections().get("pilot").unwrap();
    assert_eq!(row.last_report.unwrap().id, report.snapshot.id);
    assert_eq!(row.last_report_error, None);
    let next = scan().await;
    assert!(!noted(&next));
}

#[tokio::test]
async fn projected_scans_keep_original_failures_but_hide_receipts_after_publication_refusal() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = saved(home.path(), &state);
    let failed: ProjectedRead<()> =
        ws.scan_attempt(|_| async { Err(Error::invalid("controlled rejection")) }).await.unwrap();
    assert_eq!(failed.result.unwrap_err().code, ErrorCode::InvalidInput);
    assert_eq!(failed.original_failure.unwrap().code, ErrorCode::InvalidInput);
    assert!(failed.acquisition.is_some());
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);

    let options = SnapshotOptions::default();
    let hidden = ws
        .scan_attempt(|operation| async {
            let call = ws.scan("pilot", &options, operation).await?;
            Ok(call.with_publication_check(Err(crate::store::connection_not_found("pilot"))))
        })
        .await
        .unwrap();
    assert_eq!(hidden.result.err().unwrap().code, ErrorCode::NotFound);
    assert!(hidden.original_failure.is_none());
    assert!(hidden.acquisition.is_none());
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn a_probe_capability_cannot_label_or_start_a_scan_and_a_scan_capability_cannot_start_a_probe() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = saved(home.path(), &state);
    let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let result = ws.scan("pilot", &SnapshotOptions::default(), owner.operation().unwrap()).await;
    let attempt = owner.finish_call(result);
    assert!(attempt.into_result().is_err());
    let owner = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
    let result = ws.connections().probe(crate::ProbeRequest::Saved("pilot"), owner.operation().unwrap()).await;
    let attempt = owner.finish_call(result);
    assert_eq!(attempt.acquisition().unwrap().native_disposition, ProviderReadDisposition::NotStarted);
    assert!(attempt.into_result().is_err());
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn unwinding_the_actual_provider_future_keeps_native_debt_without_publishing_a_success() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    state.mode.store(4, Ordering::Release);
    let ws = Arc::new(saved(home.path(), &state));
    let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let operation = owner.operation().unwrap();
    let task_workspace = ws.clone();
    let task = tokio::spawn(async move {
        task_workspace.connections().probe(crate::ProbeRequest::Saved("pilot"), operation).await
    });
    let Err(error) = task.await else { panic!("fixture must panic before returning a call") };
    assert!(error.is_panic());
    let attempt = owner.finish_call::<ServerInfo>(Err(Error::internal("controlled caller panic boundary")));
    assert_eq!(attempt.acquisition().unwrap().native_disposition, ProviderReadDisposition::Unconfirmed);
    assert!(attempt.into_result().is_err());
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    assert!(ws.reports().history("pilot").unwrap().reports.is_empty());
}

#[tokio::test]
async fn successful_scan_acquisition_with_failed_journal_finalization_has_no_original_failure_or_saved_report() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = saved(home.path(), &state);
    let gate = ws.source_gate_for("pilot");
    *state.fail_finalization.lock().unwrap() = Some(ws.route_admission_path("pilot").join(".state.json.new"));
    let owner = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
    let result = ws.scan("pilot", &SnapshotOptions::default(), owner.operation().unwrap()).await;
    let attempt = owner.finish_call(result);
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    assert!(attempt.original().is_none());
    assert!(attempt.original_failure().is_none());
    assert_eq!(attempt.acquisition().unwrap().original_failure, None);
    assert_eq!(attempt.acquisition().unwrap().native_disposition, ProviderReadDisposition::Quiescent);
    assert_eq!(
        attempt.acquisition().unwrap().finalization_failure.as_ref().unwrap().stop,
        Some(CollectionStop::StorageFailed)
    );
    assert!(!gate.is_closed(), "actual native owner is quiet");
    assert!(
        ws.collection_admission_status().await.unwrap().source_quiescence_required,
        "failed journal confirmation retains durable debt"
    );
    assert!(ws.reports().history("pilot").unwrap().reports.is_empty());
    let projected = project_scan_attempt(attempt).unwrap();
    let culprit_core::ObservedScanAttempt::FinalizationFailed { original_failure, error, acquisition } = projected
    else {
        panic!("finalization-only failure")
    };
    assert!(original_failure.is_none());
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::StorageFailed);
    let ProviderAcquisitionReport::Available { evidence, .. } = acquisition else {
        panic!("original acquisition retained")
    };
    assert_eq!(evidence.original_failure, None);
    assert_eq!(evidence.finalization_failure.as_ref().unwrap().stop, Some(CollectionStop::StorageFailed));
    assert!(ws.reports().history("pilot").unwrap().reports.is_empty());
}
