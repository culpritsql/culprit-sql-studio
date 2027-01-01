use super::*;
use crate::{NewConnection, Provider, ProviderReads, ServerStatement, TelemetryProvider, Workspace};
use async_trait::async_trait;
use culprit_core::{
    LiveState, SnapshotDraft as Snapshot,
    telemetry::{CollectionRequest, CollectionSelection, SnapshotDataset},
};
use culprit_model::{
    AuthKind, EngineId, ServerInfo,
    error::{Error, ErrorCode},
    interactive::{ExplainMode, ResultSet},
    limits::{OBSERVE_TIMEOUT, PREVIEW_TIMEOUT, QUERY_TIMEOUT},
    snapshot_options::SnapshotOptions,
};
use culprit_model::{error::Result, error_detail::CollectionStop};
use culprit_native_collector::collector::{
    capture::{CollectionAdmissionWindow, ReadAdmission},
    fleet::FleetSourceAdmission,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::engine_ids;
use culprit_protocol::SourceAdmissionRoute;
use culprit_protocol::SourceShutdown;
use culprit_protocol::provider_observation::ProviderReadKind;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct State {
    engine: Option<EngineId>,
    factories: AtomicUsize,
    writes: AtomicUsize,
    pause_write: AtomicBool,
    write_entered: tokio::sync::Notify,
    write_release: tokio::sync::Notify,
    reads: AtomicUsize,
    pause_classification: AtomicBool,
    classification_entered: tokio::sync::Notify,
    classification_release: tokio::sync::Notify,
    explains: AtomicUsize,
    /// Runs when an operation has its answer and starts to settle.
    while_settling: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    plan: std::sync::Mutex<Option<Plan>>,
    progress: std::sync::Mutex<Option<culprit_core::QueryProgress>>,
    wait_engine: std::sync::Mutex<Option<EngineId>>,
    enrichments: AtomicUsize,
    uncertain: AtomicBool,
    stop_snapshot: AtomicBool,
    poison_snapshot: AtomicBool,
    poison_enrichment: AtomicBool,
    changes_denied: AtomicBool,
    /// Statements run past their limit. The server then takes a few seconds to confirm that they stopped.
    outlasts_limit: AtomicBool,
    /// Statements run until their caller asks for a stop.
    runs_until_stopped: AtomicBool,
    never_confirms_a_stop: AtomicBool,
    live_timeout: AtomicBool,
    malformed_discovery: AtomicBool,
    discovery_denied: AtomicBool,
    stop_discovery: AtomicBool,
    uncertain_after_discovery: AtomicBool,
    entered: tokio::sync::Notify,
}
struct FixtureProvider(Arc<State>);
impl FixtureProvider {
    async fn work(&self, limit: std::time::Duration) -> Result<()> {
        if self.0.runs_until_stopped.load(Ordering::Acquire) {
            self.0.entered.notify_one();
            Unanswered::begin().stop_asked().await;
            self.0.uncertain.store(self.0.never_confirms_a_stop.load(Ordering::Acquire), Ordering::Release);
            return Err(CollectionStop::Cancelled.error());
        }
        if self.0.outlasts_limit.load(Ordering::Acquire) {
            tokio::time::sleep(limit + std::time::Duration::from_millis(5_750)).await;
            return Err(CollectionStop::TimedOut.error());
        }
        Ok(())
    }
}
#[async_trait]
impl TelemetryProvider for FixtureProvider {
    async fn check_lost_read(
        &self,
        _: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        culprit_protocol::lost_read::ReadCheck::unknown(culprit_protocol::lost_read::EndUnknown::Unsupported)
    }
    async fn telemetry_intervals(
        &self,
        _: &culprit_protocol::collector_fleet::IntervalDiscoveryRequest,
        _: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<culprit_protocol::collector_fleet::IntervalDiscoveryPage> {
        self.0.entered.notify_one();
        if self.0.stop_discovery.load(Ordering::Acquire) {
            std::future::pending::<()>().await;
        }
        if self.0.uncertain_after_discovery.swap(false, Ordering::AcqRel) {
            self.0.uncertain.store(true, Ordering::Release);
        }
        if self.0.discovery_denied.load(Ordering::Acquire) {
            return Err(Error::new(ErrorCode::PermissionDenied, "fixture history denied"));
        }
        let from = if self.0.malformed_discovery.load(Ordering::Acquire) {
            "2026-11-10T07:00:00Z"
        } else {
            "2026-11-10T06:00:00Z"
        };
        Ok(culprit_protocol::collector_fleet::IntervalDiscoveryPage {
            partition: culprit_protocol::SourcePartition::Target,
            database: culprit_model::identity::DatabaseIdentity::server(
                engine_ids::POSTGRES,
                "db",
                "fixture.invalid",
                5432,
                None,
            ),
            source: "native-history".into(),
            observed_at: "2026-11-10T08:01:00Z".into(),
            metadata_from: None,
            records: Some(true),
            intervals: vec![culprit_model::time::TelemetryInterval {
                native_id: "native-interval-1".into(),
                from: from.into(),
                until: "2026-11-10T07:00:00Z".into(),
            }],
            next_cursor: None,
        })
    }
}
#[async_trait]
impl crate::ScanSource for FixtureProvider {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster()
            .require(&(self.0.engine.clone().unwrap_or(engine_ids::POSTGRES)))
            .unwrap()
    }
    fn source_shutdown(&self) -> SourceShutdown {
        if let Some(run) = self.0.while_settling.lock().unwrap().take() {
            run();
        }
        if self.0.uncertain.load(Ordering::Acquire) { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        self.0.entered.notify_one();
        if self.0.stop_snapshot.load(Ordering::Acquire) {
            std::future::pending::<()>().await;
        }
        self.0.uncertain.store(self.0.poison_snapshot.load(Ordering::Acquire), Ordering::Release);
        culprit_core::SnapshotAcquisition::from_snapshot(
            serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap(),
        )
    }
    async fn probe(&self) -> Result<ServerInfo> {
        self.work(OBSERVE_TIMEOUT).await?;
        Err(unused())
    }
}

#[async_trait]
impl ProviderReads for FixtureProvider {
    async fn recorded_changes_in(
        &self,
        _: &str,
        _engine: culprit_model::engine_access::EngineAccess,
    ) -> Result<Vec<culprit_core::ChangeEvent>> {
        self.0.enrichments.fetch_add(1, Ordering::Relaxed);
        if self.0.poison_enrichment.load(Ordering::Acquire) {
            self.0.uncertain.store(true, Ordering::Release);
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        if self.0.changes_denied.load(Ordering::Acquire) {
            return Err(Error::new(ErrorCode::PermissionDenied, "change history unavailable"));
        }
        Ok(vec![])
    }
    async fn stored_plan(&self, _: &str, _: &str) -> Result<Option<Plan>> {
        Ok(self.0.plan.lock().unwrap().clone())
    }
    async fn query_progress(&self, _: &str, _: bool) -> Result<culprit_core::QueryProgress> {
        self.0.progress.lock().unwrap().clone().ok_or_else(unused)
    }
    async fn wait_sample(&self, seconds: u32) -> Result<culprit_core::WaitSample> {
        Ok(culprit_core::WaitSample {
            engine: self.0.wait_engine.lock().unwrap().clone().ok_or_else(unused)?,
            taken_at: "2026-01-01T00:00:00Z".into(),
            seconds: f64::from(seconds),
            method: culprit_model::i18n::ReportText::display_only(""),
            total_ms: 0.0,
            categories: Vec::new(),
            signals: Vec::new(),
            active_sessions: None,
            notes: Vec::new(),
        })
    }
}

#[async_trait]
impl crate::QuerySession for FixtureProvider {
    async fn explain(&self, _: &str, mode: ExplainMode) -> Result<Plan> {
        self.0.explains.fetch_add(1, Ordering::Relaxed);
        self.work(if mode == ExplainMode::Analyze { QUERY_TIMEOUT } else { OBSERVE_TIMEOUT }).await?;
        self.0.plan.lock().unwrap().clone().ok_or_else(unused)
    }
    async fn live(&self) -> Result<LiveState> {
        if self.0.live_timeout.load(Ordering::Relaxed) {
            return Err(Error::new(ErrorCode::Timeout, "unconfirmed fixture timeout"));
        }
        Err(unused())
    }
    async fn preview(&self, _: &str, _: usize) -> Result<ResultSet> {
        self.0.reads.fetch_add(1, Ordering::Relaxed);
        self.work(PREVIEW_TIMEOUT).await?;
        Err(unused())
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        self.0.reads.fetch_add(1, Ordering::Relaxed);
        self.work(QUERY_TIMEOUT).await?;
        Err(unused())
    }
}

#[async_trait]
impl Provider for FixtureProvider {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
    }
    async fn explain_hypothetical(&self, _: &str, _: &[String]) -> Result<Plan> {
        self.0.plan.lock().unwrap().clone().ok_or_else(unused)
    }
    async fn statement_types(&self, _: &str) -> Result<Option<Vec<ServerStatement>>> {
        if self.0.pause_classification.load(Ordering::Acquire) {
            self.0.classification_entered.notify_one();
            self.0.classification_release.notified().await;
        }
        Ok(None)
    }
    async fn execute(&self, _: &str, _: usize) -> Result<ResultSet> {
        self.0.writes.fetch_add(1, Ordering::Relaxed);
        self.work(QUERY_TIMEOUT).await?;
        if self.0.pause_write.load(Ordering::Acquire) {
            self.0.write_entered.notify_one();
            self.0.write_release.notified().await;
            return Ok(ResultSet {
                columns: vec![],
                rows: vec![],
                truncated: false,
                elapsed_ms: 0.0,
                messages: vec![],
            });
        }
        Err(unused())
    }
}

#[tokio::test(start_paused = true)]
async fn a_statement_stopped_at_its_limit_leaves_the_connection_usable() {
    let sql = "SELECT 1";
    for call in ["read", "preview", "change", "estimated plan", "measured plan"] {
        let home = tempfile::tempdir().unwrap();
        let state = Arc::new(State::default());
        let ws = configured(home.path(), &state);
        let connections = ws.connections();
        let pilot = connections.select("pilot").unwrap();
        let execution = ws.execution();
        state.outlasts_limit.store(true, Ordering::Release);
        let error = match call {
            "read" => execution.run_read("pilot", sql, 10).await.map(drop),
            "preview" => {
                let route = pilot.route().unwrap();
                execution.read_on(&route, sql, 10, true).await.map(drop)
            }
            "change" => execution.run("pilot", "UPDATE orders SET status = 1", 10, true).await.map(drop),
            "estimated plan" => execution.explain(&pilot, sql, ExplainMode::Estimated).await.map(drop),
            _ => execution.explain(&pilot, sql, ExplainMode::Analyze).await.map(drop),
        }
        .unwrap_err();
        assert_eq!(
            error.detail,
            Some(culprit_model::error::ErrorDetail::CollectionStopped(CollectionStop::TimedOut)),
            "{call}: the provider's confirmation arrived"
        );
        state.outlasts_limit.store(false, Ordering::Release);
        let reads = state.reads.load(Ordering::Relaxed);
        assert_eq!(execution.run_read("pilot", sql, 10).await.unwrap_err().code, unused().code, "{call}");
        assert_eq!(state.reads.load(Ordering::Relaxed), reads + 1, "{call}: the next read was refused");
    }
}

#[tokio::test]
async fn settled_production_write_does_not_deliver_or_rotate_a_lost_route_approval() {
    for edit in [None, Some(false), Some(true)] {
        let home = tempfile::tempdir().unwrap();
        let state = Arc::new(State::default());
        state.pause_write.store(true, Ordering::Release);
        let ws = configured(home.path(), &state);
        ws.connections().set_environment("pilot", culprit_model::Environment::Production).unwrap();
        let sql = "UPDATE orders SET status = 1";
        let token = ws
            .execution()
            .prepare_run_approval(&ws.connections().select("pilot").unwrap(), &[sql.into(), "SELECT 1".into()])
            .unwrap()
            .unwrap();
        let connections = ws.connections();
        let pilot = connections.select("pilot").unwrap();
        let execution = ws.execution();
        let mut run = Box::pin(tokio::time::timeout(
            std::time::Duration::from_secs(60),
            execution.run_editor_statement(&pilot, sql, 100, Some(&token)),
        ));
        tokio::select! {
            _ = state.write_entered.notified() => {}
            _ = &mut run => panic!("the approved write did not reach the provider"),
        }
        match edit {
            Some(false) => {
                ws.connections().remove("pilot").unwrap().report_retirement.unwrap();
            }
            Some(true) => {
                ws.connections()
                    .replace(NewConnection {
                        name: "pilot".into(),
                        input: "postgres://reader@replacement.example.test/orders".into(),
                        auth: Some(AuthKind::NONE),
                        ..Default::default()
                    })
                    .unwrap();
            }
            None => {}
        }
        state.write_release.notify_one();
        let result = run.await.expect("the approved write did not settle");
        if edit.is_some() {
            let error = result.unwrap_err();
            assert_ne!(error.message, crate::execution::approval::refused().message);
            assert_same_refusal(error, &crate::execution::approval::result_withheld(), "approved write");
        } else {
            assert!(result.unwrap().1.is_some());
        }
        assert_eq!(state.writes.load(Ordering::SeqCst), 1);
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
        assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
    }
}

fn save_a_report(ws: &Workspace, name: &str) {
    let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let directory = ws.paths().reports_dir(&ws.connections().id(name).unwrap());
    crate::reports::save(&directory, &crate::fixture_admission::analyze_fixture(snapshot)).unwrap();
}

/// The person chose a connection, then its name was given to another server before the call arrived.
#[tokio::test]
async fn a_chosen_connection_is_never_swapped_for_the_one_that_took_its_name() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let connections = ws.connections();
    let chosen = connections.select("pilot").unwrap();
    let write = "UPDATE orders SET status = 1";
    ws.connections().set_environment("pilot", culprit_model::Environment::Production).unwrap();
    let approval = ws
        .execution()
        .prepare_run_approval(&ws.connections().select("pilot").unwrap(), &[write.into()])
        .unwrap()
        .unwrap();

    ws.connections().remove("pilot").unwrap().report_retirement.unwrap();
    add_pilot(&ws);
    let options = culprit_model::sql::TablePreviewOptions {
        schema: "public".into(),
        table: "orders".into(),
        filter: None,
        order: None,
        limit: 1,
    };
    let execution = ws.execution();
    let statements = [write.to_string()];
    let connections = ws.connections();
    let replacement = connections.select("pilot").unwrap();
    save_a_report(&ws, "pilot");
    let changes = crate::changes::ChangeRequest { cloud: Some(false), ..Default::default() };
    let events = crate::EventsRequest { cloud: Some(false), ..Default::default() };
    let refused = [
        ("read", execution.run_editor_statement(&chosen, "SELECT 1", 1, None).await.err()),
        ("write", execution.run_editor_statement(&chosen, write, 1, None).await.err()),
        ("approved write", execution.run_editor_statement(&chosen, write, 1, Some(&approval)).await.err()),
        ("explain", execution.explain(&chosen, "SELECT 1", ExplainMode::Estimated).await.err()),
        ("explain analyze", execution.explain(&chosen, "SELECT 1", ExplainMode::Analyze).await.err()),
        ("catalog", execution.catalog(&chosen).await.err()),
        ("preview", execution.preview_table(&chosen, &options).await.err()),
        ("live", execution.live(&chosen).await.err()),
        ("waits", execution.wait_sample(&chosen, 1).await.err()),
        ("progress", execution.query_progress(&chosen, "7", false).await.err()),
        ("deadlocks", execution.deadlocks(&chosen, 1.0).await.err()),
        ("lint", ws.lint_sql(&chosen, "DROP TABLE orders").err()),
        ("drift", ws.drift(&chosen, &replacement).err()),
        ("drift the other way", ws.drift(&replacement, &chosen).err()),
        ("changes", ws.timeline().changes(&chosen, &changes).await.err()),
        ("events", ws.timeline().events(&chosen, &events).await.err()),
        ("cloud", ws.timeline().cloud(&chosen, &events).await.err()),
        ("mark", ws.timeline().mark(&chosen, "deploy", None, "test").err()),
        ("unmark", ws.timeline().unmark(&chosen, "deploy").err()),
    ];
    // Any other error would mean the call got as far as the replacement.
    for (call, error) in refused {
        let expected = match call {
            "approved write" => crate::execution::approval::refused(),
            _ => culprit_protocol::SessionActionTarget::changed(),
        };
        assert_same_refusal(error.unwrap_or_else(|| panic!("{call} was accepted")), &expected, call);
    }
    // A question about a connection that is gone is refused, or its approval is good for nothing.
    if let Ok(Some(late)) = execution.prepare_run_approval(&chosen, &statements) {
        let now = ws.connections();
        assert!(execution.run_editor_statement(&now.select("pilot").unwrap(), write, 1, Some(&late)).await.is_err());
    }
    assert_eq!(state.factories.load(Ordering::SeqCst), 0, "the replacement was contacted");
    assert_eq!(state.writes.load(Ordering::SeqCst), 0);
    assert!(ws.timeline().marks("pilot").unwrap().is_empty());
}

/// The name was given to another server after this one had answered. Its answer must not appear under that name.
#[tokio::test]
async fn an_answer_is_withheld_when_its_connection_changed_while_settling() {
    let plan = r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#;
    let preview = culprit_model::sql::TablePreviewOptions {
        schema: "public".into(),
        table: "orders".into(),
        filter: None,
        order: None,
        limit: 1,
    };
    let resources = culprit_protocol::ResourceDiscoveryRequest {
        kind: culprit_model::identity::SharedResourceKind::Instance,
        budget: Default::default(),
    };
    for call in [
        "explain",
        "explain with an index",
        "catalog",
        "preview",
        "read",
        "live",
        "waits",
        "progress",
        "deadlocks",
        "resources",
    ] {
        let home = tempfile::tempdir().unwrap();
        let state = Arc::new(State::default());
        let ws = configured(home.path(), &state);
        *state.plan.lock().unwrap() = Some(crate::fixture_admission::parse_plan_fixture(plan).unwrap());
        *state.wait_engine.lock().unwrap() = Some(engine_ids::POSTGRES);
        let store = crate::store::Store::new(ws.paths());
        let mut replacement = store.get("pilot").unwrap();
        replacement.id = crate::store::new_connection_id().unwrap();
        *state.while_settling.lock().unwrap() = Some(Box::new(move || {
            store.insert_or_replace("pilot", replacement, true).unwrap();
        }));
        let (connections, execution) = (ws.connections(), ws.execution());
        let shown = connections.select("pilot").unwrap();
        let route = shown.route().unwrap();
        let error = match call {
            "explain" => execution.explain(&shown, "SELECT 1", ExplainMode::Estimated).await.err(),
            "explain with an index" => {
                execution.explain_hypothetical_on(&route, "SELECT 1", &["CREATE INDEX i ON t (c)".into()]).await.err()
            }
            "catalog" => execution.catalog(&shown).await.err(),
            "preview" => execution.preview_table(&shown, &preview).await.err(),
            "read" => execution.run_editor_statement(&shown, "SELECT 1", 1, None).await.err(),
            "live" => execution.live(&shown).await.err(),
            "waits" => execution.wait_sample(&shown, 1).await.err(),
            "progress" => execution.query_progress(&shown, "7", false).await.err(),
            "deadlocks" => execution.deadlocks(&shown, 1.0).await.err(),
            _ => ws.discover_resources(&shown, &resources).await.err(),
        };
        assert!(state.while_settling.lock().unwrap().is_none(), "{call} never reached the server");
        let expected = match call {
            // The statement ran, so say that its result is held back.
            "read" => crate::execution::approval::result_withheld(),
            _ => culprit_protocol::SessionActionTarget::changed(),
        };
        assert_same_refusal(error.unwrap_or_else(|| panic!("{call} was answered")), &expected, call);
    }
}

#[tokio::test]
async fn production_approval_refused_before_dispatch_does_not_claim_a_write_was_sent() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    ws.connections().set_environment("pilot", culprit_model::Environment::Production).unwrap();
    let sql = "UPDATE orders SET status = 1";
    let token = ws
        .execution()
        .prepare_run_approval(&ws.connections().select("pilot").unwrap(), &[sql.into()])
        .unwrap()
        .unwrap();
    let connections = ws.connections();
    let pilot = connections.select("pilot").unwrap();
    let gate = ws.source_gate_for("pilot");
    let permit = gate.acquire().await.unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    BEFORE_SOURCE_GATE.set(Some(entered.clone()));
    let execution = ws.execution();
    let mut run = Box::pin(tokio::time::timeout(
        std::time::Duration::from_secs(60),
        execution.run_editor_statement(&pilot, sql, 100, Some(&token)),
    ));
    tokio::select! {
        _ = entered.notified() => {}
        _ = &mut run => panic!("the write did not reach the held source gate"),
    }
    ws.connections().remove("pilot").unwrap().report_retirement.unwrap();
    drop(permit);
    let error = run.await.expect("the write did not settle").unwrap_err();
    assert_same_refusal(error, &crate::execution::approval::refused(), "queued production write");
    assert_eq!(state.writes.load(Ordering::SeqCst), 0);
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
}

fn unused() -> Error {
    Error::new(ErrorCode::Unsupported, "unused fixture operation")
}
fn workspace(home: &std::path::Path, state: &Arc<State>) -> Workspace {
    workspace_with_roster(home, state, culprit_portable_roster::builtin_roster())
}

fn provisioned_workspace(home: &std::path::Path, roster: culprit_model::Roster) -> Workspace {
    use std::{
        collections::HashMap,
        path::PathBuf,
        sync::{LazyLock, Mutex},
    };
    static STORES: LazyLock<Mutex<HashMap<PathBuf, Arc<crate::secrets::Memory>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let dir = home.join("workspace");
    let mut stores = STORES.lock().unwrap();
    let store = stores.entry(dir.clone()).or_insert_with(|| Arc::new(crate::secrets::Memory::default())).clone();
    drop(stores);
    if dir.exists() {
        Workspace::open_in(&dir, Arc::new(roster)).with_secrets(store).unwrap()
    } else {
        Workspace::create_in(&dir, Arc::new(roster), store).unwrap()
    }
}

fn workspace_with_roster(home: &std::path::Path, state: &Arc<State>, roster: culprit_model::Roster) -> Workspace {
    let state = state.clone();
    let engine = state.engine.clone().unwrap_or(engine_ids::POSTGRES);
    let admitted = roster.resolve(&engine).is_ok();
    let workspace = provisioned_workspace(home, roster);
    if !admitted {
        return workspace;
    }
    workspace
        .with_provider(
            engine.clone(),
            crate::ProviderRegistration::new(
                engine,
                Arc::new(move |_, _context| {
                    state.factories.fetch_add(1, Ordering::Relaxed);
                    Ok(Box::new(FixtureProvider(state.clone())))
                }),
                crate::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap()
}
fn configured(home: &std::path::Path, state: &Arc<State>) -> Workspace {
    let workspace = workspace(home, state);
    add_pilot(&workspace);
    workspace
}

fn add_pilot(workspace: &Workspace) {
    workspace
        .connections()
        .add(NewConnection {
            name: "pilot".into(),
            input: "postgres://reader@fixture.invalid/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
}

#[tokio::test]
async fn ambiguous_plan_queries_cannot_open_a_provider_or_select_report_context() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let route = ws.connections().saved_route("pilot").unwrap();
    let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let mut report = crate::fixture_admission::analyze_fixture(snapshot);
    let mut planned = report.snapshot.queries()[0].clone();
    planned.id = "Q".into();
    planned.plan = Some(
        crate::fixture_admission::parse_plan_fixture(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#)
            .unwrap(),
    );
    *state.plan.lock().unwrap() = planned.plan.clone();
    let mut unplanned = planned.clone();
    unplanned.plan = None;
    unplanned.plans.clear();
    unplanned.plan_id = None;
    unplanned.plan_history = None;
    let mut peer = unplanned.clone();
    peer.id = "q".into();
    report.snapshot.workload.as_mut().unwrap().queries = vec![planned, unplanned, peer];
    for _ in 0..2 {
        let selection = crate::reporting::ReportSelection::new(&report);
        assert_eq!(selection.contains_query("q"), Some(true));
        for id in ["Q", "", "  "] {
            assert_eq!(selection.contains_query(id), Some(false));
            for variant in [None, Some("current")] {
                let error =
                    ws.execution().select_query_plan_on(&route, Some(&report), id, variant).await.err().unwrap();
                assert_eq!(error.code, ErrorCode::NotFound);
            }
        }
        report.snapshot.workload.as_mut().unwrap().queries.reverse();
    }
    assert_eq!(state.factories.load(Ordering::Acquire), 0);
    assert_eq!(state.explains.load(Ordering::Acquire), 0);
    let plan = ws.execution().select_query_plan_on(&route, Some(&report), "absent", Some("current")).await.unwrap();
    assert!(!plan.from_report);
    assert_eq!(state.factories.load(Ordering::Acquire), 1);
    state.uncertain.store(true, Ordering::Release);
    let error =
        ws.execution().select_query_plan_on(&route, Some(&report), "absent", Some("current")).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(state.factories.load(Ordering::Acquire), 2);
}

#[tokio::test]
async fn historical_plan_keeps_catalog_marks_without_borrowing_workload_timing() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State { engine: Some(engine_ids::MSSQL), ..Default::default() });
    let ws = workspace(home.path(), &state);
    ws.connections()
        .add(NewConnection {
            name: "history".into(),
            input: "mssql://reader@fixture.invalid/orders".into(),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    query.plan_id = Some("101".into());
    query.plans.clear();
    query.plan_history = None;
    let query_id = query.id.clone();
    let mut native =
        crate::fixture_admission::parse_plan_fixture(include_str!("../../tests/insights/mssql-grant.sqlplan")).unwrap();
    native.facts_mut().recorded_execution = None;
    native.facts_mut().constants_redacted = false;
    *state.plan.lock().unwrap() = Some(native);
    let mut report = crate::fixture_admission::analyze_fixture(snapshot.clone());
    report.snapshot = snapshot;
    let route = ws.connections().saved_route("history").unwrap();
    let plan = ws.execution().select_query_plan_on(&route, Some(&report), &query_id, Some("99")).await.unwrap().plan;
    assert_eq!(plan.facts.server_maxdop, Some(0));
    assert_eq!(plan.facts.cost_threshold_for_parallelism, Some(5.0));
    let props = serde_json::to_value(&plan.props).unwrap();
    assert_eq!(props[culprit_plans::insights::SERVER_MAXDOP], "0");
    assert_eq!(props[culprit_plans::insights::COST_THRESHOLD], "5");
    assert!(plan.facts.recorded_execution.is_none());
    assert_eq!(
        plan.insights.as_ref().unwrap().note.as_deref().unwrap(),
        format!(
            "{} {}",
            culprit_model::t!("engine.execution.retained.no_match"),
            culprit_model::t!("engine.execution.retained.structural")
        ),
    );
}

#[tokio::test]
async fn fetched_plan_is_admitted_before_contextual_presentation() {
    use crate::execution::CONTEXTUAL_PLAN_ENTERED;

    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let narrow = workspace_with_roster(
        home.path(),
        &state,
        culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap(),
    );
    add_pilot(&narrow);
    let plan =
        crate::fixture_admission::parse_plan_fixture(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#)
            .unwrap();
    let full = workspace(home.path(), &state);
    use crate::fixture_admission::{plan_with_owner, unary_plan_fields};
    let foreign_root = plan_with_owner(&plan, engine_ids::MYSQL);
    let deep = Plan::new(unary_plan_fields(&foreign_root, usize::from(culprit_model::engine_owners::MAX_OWNER_DEPTH)))
        .unwrap();
    let mismatch = Error::invalid(culprit_model::t!("collection.invalid_source"));
    for (response, expected) in [(foreign_root, mismatch), (deep, culprit_model::plan::too_deep())] {
        *state.plan.lock().unwrap() = Some(response);
        for selected in [&narrow, &full] {
            CONTEXTUAL_PLAN_ENTERED.set(false);
            let error = selected
                .execution()
                .query_plan(
                    "pilot",
                    crate::QueryPlanRequest { query_id: "orders", plan_id: Some("current"), report_id: None },
                )
                .await
                .unwrap_err();
            assert_same_refusal(error, &expected, "fetched plan");
            assert!(!CONTEXTUAL_PLAN_ENTERED.get());
        }
    }
    *state.plan.lock().unwrap() = Some(plan);
    assert!(
        narrow
            .execution()
            .query_plan(
                "pilot",
                crate::QueryPlanRequest { query_id: "orders", plan_id: Some("current"), report_id: None }
            )
            .await
            .unwrap()
            .into_plan()
            .view
            .is_some()
    );
    assert!(CONTEXTUAL_PLAN_ENTERED.get());
}

#[tokio::test]
async fn progress_refuses_a_foreign_reply_and_omits_an_excluded_optional_plan() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let workspace = workspace_with_roster(
        home.path(),
        &state,
        culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap(),
    );
    add_pilot(&workspace);
    let progress = |engine| culprit_core::QueryProgress::unobserved("42", engine, "2026-01-01T00:00:00Z".into());
    *state.progress.lock().unwrap() = Some(progress(engine_ids::MYSQL));
    let error = workspace
        .execution()
        .query_progress(&workspace.connections().select("pilot").unwrap(), "42", true)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));

    let mut reply = progress(engine_ids::POSTGRES);
    reply.running = Some(true);
    reply.elapsed_ms = Some(12.0);
    let plan =
        crate::fixture_admission::parse_plan_fixture(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#)
            .unwrap();
    let foreign = crate::fixture_admission::plan_with_owner(&plan, engine_ids::MYSQL);
    reply.plan = Some(foreign);
    reply.request_key = Some("foreign-request".into());
    *state.progress.lock().unwrap() = Some(reply.clone());
    let shown = workspace
        .execution()
        .query_progress(&workspace.connections().select("pilot").unwrap(), "42", true)
        .await
        .unwrap();
    assert!(shown.plan.is_none() && shown.request_key.is_none());
    assert_eq!((shown.running, shown.elapsed_ms), (Some(true), Some(12.0)));
    let full = workspace_with_roster(home.path(), &state, culprit_portable_roster::builtin_roster());
    let shown =
        full.execution().query_progress(&full.connections().select("pilot").unwrap(), "42", true).await.unwrap();
    assert!(
        shown.plan.is_none() && shown.request_key.is_none(),
        "membership in the roster does not confer request ownership"
    );
    assert_eq!((shown.running, shown.elapsed_ms), (Some(true), Some(12.0)));

    reply.plan = Some(plan);
    *state.progress.lock().unwrap() = Some(reply);
    assert!(
        workspace
            .execution()
            .query_progress(&workspace.connections().select("pilot").unwrap(), "42", true)
            .await
            .unwrap()
            .plan
            .unwrap()
            .view
            .is_some()
    );
}

#[tokio::test]
async fn progress_validates_the_original_shape_and_the_requested_session() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let full = configured(home.path(), &state);
    let narrow = workspace_with_roster(
        home.path(),
        &state,
        culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap(),
    );
    let at = "2026-01-01T00:00:01Z";
    let mut reply = culprit_core::QueryProgress::unobserved("42", engine_ids::POSTGRES, at.into());
    reply.running = Some(true);
    reply.session_context = Some(Box::new(culprit_protocol::activity::SessionProgressContext {
        source: "fixture-sessions".into(),
        context: culprit_protocol::NativeReadContext {
            target: culprit_model::identity::DatabaseIdentity::server(
                engine_ids::POSTGRES,
                "demo",
                "fixture.invalid",
                5432,
                None,
            )
            .into(),
            partition: culprit_protocol::SourcePartition::InstanceLocal { member: None, epoch: None },
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: at.into(),
            database_writable: None,
        },
        observed_at: at.into(),
        session: "42".into(),
        database: "demo".into(),
    }));
    assert!(reply.session_context.as_ref().unwrap().is_valid());
    let plan =
        crate::fixture_admission::parse_plan_fixture(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#)
            .unwrap();
    reply.plan = Some(crate::fixture_admission::plan_with_owner(&plan, engine_ids::MYSQL));
    *state.progress.lock().unwrap() = Some(reply.clone());
    for workspace in [&full, &narrow] {
        let error = workspace
            .execution()
            .query_progress(&workspace.connections().select("pilot").unwrap(), "42", true)
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
    }

    reply.session_context = None;
    *state.progress.lock().unwrap() = Some(reply);
    assert!(
        narrow
            .execution()
            .query_progress(&narrow.connections().select("pilot").unwrap(), "42", true)
            .await
            .unwrap()
            .plan
            .is_none()
    );

    *state.progress.lock().unwrap() =
        Some(culprit_core::QueryProgress::unobserved("43", engine_ids::POSTGRES, at.into()));
    let error =
        full.execution().query_progress(&full.connections().select("pilot").unwrap(), "42", false).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
}

#[tokio::test]
async fn wait_sampling_requires_the_saved_route_owner_even_under_the_full_roster() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let workspace = configured(home.path(), &state);
    *state.wait_engine.lock().unwrap() = Some(engine_ids::MSSQL);
    let error =
        workspace.execution().wait_sample(&workspace.connections().select("pilot").unwrap(), 1).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
    *state.wait_engine.lock().unwrap() = Some(engine_ids::POSTGRES);
    assert_eq!(
        workspace.execution().wait_sample(&workspace.connections().select("pilot").unwrap(), 1).await.unwrap().engine,
        engine_ids::POSTGRES
    );
}

#[tokio::test]
async fn replacing_a_development_alias_while_waiting_to_write_refuses_the_changed_route() {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };

    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let workspace = configured(home.path(), &state);
    workspace.store.update("pilot", |row| row.environment = culprit_model::Environment::Development).unwrap();
    let original = workspace.store.get("pilot").unwrap();
    let gate = workspace.source_gate_for("pilot");
    let occupied = gate.acquire().await.unwrap();
    let execution = workspace.execution();
    let write = execution.run("pilot", "DELETE FROM orders", 1, false);
    tokio::pin!(write);
    poll_fn(|cx| match write.as_mut().poll(cx) {
        Poll::Pending => Poll::Ready(()),
        Poll::Ready(result) => panic!("the write should pass the development guard and wait for admission: {result:?}"),
    })
    .await;
    workspace
        .connections()
        .replace(NewConnection {
            name: "pilot".into(),
            input: "postgres://reader@replacement.invalid/orders".into(),
            auth: Some(AuthKind::NONE),
            environment: culprit_model::Environment::Production,
            ..Default::default()
        })
        .unwrap();
    assert_ne!(workspace.store.get("pilot").unwrap().id, original.id);
    drop(occupied);
    let error = write.await.unwrap_err();
    let expected = culprit_protocol::SessionActionTarget::changed();
    assert_eq!((error.code, error.message, error.hint), (expected.code, expected.message, expected.hint));
    assert_eq!(state.factories.load(Ordering::Relaxed), 0);
    assert_eq!(state.writes.load(Ordering::Relaxed), 0);
}
fn request() -> CollectionRequest {
    CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: Default::default(),
    }
}

fn discovery_admission(workspace: &Workspace, name: &str) -> FleetSourceAdmission<'static> {
    FleetSourceAdmission {
        start: ReadAdmission::granted(
            CollectionAdmissionWindow::new(tokio::time::Instant::now(), &Default::default()).unwrap(),
        ),
        route_revision: Some(workspace.connections().route_revision(name).unwrap()),
        investigation: None,
        profile: None,
        definitions: None,
        statements: None,
        when_busy: Default::default(),
    }
}

fn discovery_request() -> culprit_protocol::collector_fleet::IntervalDiscoveryRequest {
    culprit_protocol::collector_fleet::IntervalDiscoveryRequest {
        from: "2026-11-10T06:30:00Z".into(),
        until: "2026-11-10T08:00:00Z".into(),
        cursor: None,
        limit: 2,
        budget: Default::default(),
    }
}

#[tokio::test(start_paused = true)]
async fn admitted_discovery_times_out_on_an_occupied_permit_without_authentication_or_clearing_other_work() {
    struct NoAuthentication(AtomicUsize);
    #[async_trait]
    impl culprit_auth::DatabaseAuthentication for NoAuthentication {
        fn auth_kind(&self) -> AuthKind {
            AuthKind::ENTRA
        }
        async fn credential(
            &self,
            _: culprit_auth::AuthenticationInput<'_>,
            _: &dyn culprit_auth::SecretStore,
        ) -> Result<culprit_auth::DatabaseCredential> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(unused())
        }
    }
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let authentication = Arc::new(NoAuthentication(AtomicUsize::new(0)));
    let factory_state = state.clone();
    let workspace = Workspace::open_empty_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_authentication_provider(authentication.clone())
        .unwrap()
        .with_provider(
            engine_ids::POSTGRES,
            crate::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(move |_, _context| {
                    factory_state.factories.fetch_add(1, Ordering::Relaxed);
                    Ok(Box::new(FixtureProvider(factory_state.clone())))
                }),
                crate::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    add_pilot(&workspace);
    workspace
        .store
        .update("pilot", |stored| {
            stored.auth = AuthKind::ENTRA;
            stored.host = "fixture.postgres.database.azure.com".into();
        })
        .unwrap();
    let gate = workspace.source_gate_for("pilot");
    let mut occupied = gate.acquire().await.unwrap();
    occupied.begin().unwrap();
    let admitted = discovery_admission(&workspace, "pilot");
    let failure = workspace
        .discover_intervals_admitted(&workspace.connections().select("pilot").unwrap(), &discovery_request(), &admitted)
        .await
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&failure.error), CollectionStop::AdmissionExpired);
    assert_eq!(failure.source_work, Some(culprit_protocol::SourceWorkState::NotStarted));
    assert!(tokio::time::Instant::now() >= admitted.start.window().unwrap().start_before());
    assert_eq!(authentication.0.load(Ordering::SeqCst), 0);
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert!(!gate.is_closed(), "timing out a ready permit waiter cannot settle or fence its current owner");
    assert!(
        !workspace.collection_admission_status().await.unwrap().source_quiescence_required,
        "the waiter did not start native admission"
    );
    occupied.settle(SourceShutdown::Quiescent).unwrap();
    drop(occupied);
    drop(gate.acquire().await.unwrap());

    // A separate persisted debt is refused, never cleared by a new admitted operation's setup failure.
    let journal = SourceAdmission::acquire(
        workspace.collection_admission_path(),
        SourceAdmissionScope::saved(&workspace.store.get("pilot").unwrap().id),
    )
    .await
    .unwrap();
    let original = culprit_admission::observation_identity().unwrap();
    journal
        .started(
            original.observation_id.clone(),
            OperationRoute::saved(&workspace.connections().saved_route("pilot").unwrap()).start(),
        )
        .await
        .unwrap();
    drop(journal);
    let fresh = discovery_admission(&workspace, "pilot");
    let failure = workspace
        .discover_intervals_admitted(&workspace.connections().select("pilot").unwrap(), &discovery_request(), &fresh)
        .await
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&failure.error), CollectionStop::SourceUnavailable);
    assert_eq!(failure.error.message, CollectionStop::CancellationUnconfirmed.error().message);
    // This one, that is. The record still names the older read, and its server is held for that.
    assert_eq!(failure.source_work, Some(culprit_protocol::SourceWorkState::NotStarted));
    let debt = workspace.collection_admission_status().await.unwrap();
    assert!(debt.source_quiescence_required);
    assert_eq!(debt.observation_id.as_deref(), Some(original.observation_id.as_str()));
    assert_eq!(authentication.0.load(Ordering::SeqCst), 0);
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn discovery_validates_before_authentication_and_clears_ownership_only_after_a_valid_native_result() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let workspace = configured(home.path(), &state);
    let mut request = discovery_request();
    request.limit = 0;
    assert!(workspace.discover_intervals(&workspace.connections().select("pilot").unwrap(), &request).await.is_err());
    assert_eq!(state.factories.load(Ordering::Relaxed), 0);
    request.limit = 2;
    let page = workspace.discover_intervals(&workspace.connections().select("pilot").unwrap(), &request).await.unwrap();
    assert_eq!(page.intervals[0].from, "2026-11-10T06:00:00Z");
    assert!(!workspace.collection_admission_status().await.unwrap().source_quiescence_required);
    state.malformed_discovery.store(true, Ordering::Release);
    let error =
        workspace.discover_intervals(&workspace.connections().select("pilot").unwrap(), &request).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    assert!(!workspace.collection_admission_status().await.unwrap().source_quiescence_required);
}
#[tokio::test]
async fn discovery_cannot_return_success_or_admit_a_scan_after_unknown_native_shutdown() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let workspace = configured(home.path(), &state);
    state.uncertain.store(true, Ordering::Release);
    let error = workspace
        .discover_intervals(&workspace.connections().select("pilot").unwrap(), &discovery_request())
        .await
        .err()
        .unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert!(
        crate::tests::observe_provider(&workspace, ProviderReadKind::Scan, async |operation| workspace
            .scan("pilot", &SnapshotOptions::default(), operation)
            .await)
        .await
        .is_err()
    );
    assert_eq!(state.factories.load(Ordering::Relaxed), 1);
}
#[tokio::test]
async fn dropping_discovery_preserves_the_same_durable_native_debt_as_a_dropped_scan() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    state.stop_discovery.store(true, Ordering::Release);
    let workspace = Arc::new(configured(home.path(), &state));
    let reader = workspace.clone();
    let task = tokio::spawn(async move {
        let connections = reader.connections();
        let pilot = connections.select("pilot").unwrap();
        reader.discover_intervals(&pilot, &discovery_request()).await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), state.entered.notified()).await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(workspace.collection_admission_status().await.unwrap().source_quiescence_required);
    assert!(
        workspace
            .discover_intervals(&workspace.connections().select("pilot").unwrap(), &discovery_request())
            .await
            .is_err()
    );
    assert_eq!(state.factories.load(Ordering::Relaxed), 1);
}
/// Dropped work can't say what became of its connection. Somebody who cancels a connection test or a preview stays until
/// the server has said it.
#[tokio::test]
async fn only_a_stop_that_the_server_did_not_confirm_leaves_a_connection_to_acknowledge() {
    for (confirms, test) in [(true, true), (true, false), (false, true), (false, false)] {
        let home = tempfile::tempdir().unwrap();
        let state = Arc::new(State::default());
        state.runs_until_stopped.store(true, Ordering::Release);
        state.never_confirms_a_stop.store(!confirms, Ordering::Release);
        let ws = configured(home.path(), &state);
        let gate = ws.source_gate_for("pilot");
        let read = async {
            if test {
                let request = crate::ProbeRequest::Saved("pilot");
                ws.observed_probe_for_target(request, None, |task| task).await.map(drop)
            } else {
                ws.execution().run_read("pilot", "SELECT 1", 10).await.map(drop)
            }
        };
        let stopped =
            tokio::time::timeout(std::time::Duration::from_secs(5), crate::stoppable(state.entered.notified(), read));
        let _ = stopped.await.expect("it ends as soon as the server has answered");
        assert_eq!(gate.is_closed(), !confirms, "test {test}");
        let status = ws.collection_admission_status().await.unwrap();
        assert_eq!(status.source_quiescence_required, !confirms, "test {test}");
        state.runs_until_stopped.store(false, Ordering::Release);
        let _ = ws.execution().run_read("pilot", "SELECT 1", 10).await;
        assert_eq!(state.factories.load(Ordering::Relaxed), if confirms { 2 } else { 1 }, "test {test}");
    }
}
/// It may wait for a scan of several minutes.
#[tokio::test]
async fn nobody_waits_for_the_connection_of_a_read_that_was_stopped_before_it_began() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let gate = ws.source_gate_for("pilot");
    let scan = gate.acquire().await.unwrap();
    let execution = ws.execution();
    let read = crate::stoppable(async {}, execution.run_read("pilot", "SELECT 1", 10));
    assert!(tokio::time::timeout(std::time::Duration::from_secs(5), read).await.unwrap().is_none());
    assert_eq!(state.factories.load(Ordering::Relaxed), 0);
    drop(scan);
    assert!(!gate.is_closed());
    assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
}
#[tokio::test]
async fn uncertain_primary_scan_stops_enrichment_and_blocks_capture_before_and_after_restart() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    state.poison_snapshot.store(true, Ordering::Relaxed);
    let ws = configured(home.path(), &state);
    let result = crate::tests::observe_provider(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("pilot", &SnapshotOptions::default(), operation).await
    })
    .await;
    assert_eq!(CollectionStop::from_error(&result.err().unwrap()), CollectionStop::CancellationUnconfirmed);
    assert_eq!(state.enrichments.load(Ordering::Relaxed), 0);
    assert!(ws.reports().latest("pilot", Default::default()).unwrap().is_none());
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
    let capture = home.path().join("capture");
    assert!(
        ws.collect_once(&ws.connections().select("pilot").unwrap(), request(), &capture, &CancellationToken::new())
            .await
            .is_err()
    );
    assert!(!capture.exists());
    assert_eq!(state.factories.load(Ordering::Relaxed), 1);
    drop(ws);
    let restarted = workspace(home.path(), &state);
    assert!(
        crate::tests::observe_provider(&restarted, ProviderReadKind::Scan, async |operation| restarted
            .scan("pilot", &SnapshotOptions::default(), operation)
            .await)
        .await
        .is_err()
    );
    assert!(
        restarted
            .collect_once(
                &restarted.connections().select("pilot").unwrap(),
                request(),
                &capture,
                &CancellationToken::new()
            )
            .await
            .is_err()
    );
    assert_eq!(state.factories.load(Ordering::Relaxed), 1);
}
#[tokio::test]
async fn retiring_a_scan_future_retains_native_debt_and_blocks_a_replacement_factory() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    state.stop_snapshot.store(true, Ordering::Relaxed);
    let ws = Arc::new(configured(home.path(), &state));
    let gate = ws.source_gate_for("pilot");
    let task_ws = ws.clone();
    let task = tokio::spawn(async move {
        crate::tests::observe_provider(&task_ws, ProviderReadKind::Scan, async |operation| {
            task_ws.scan("pilot", &SnapshotOptions::default(), operation).await
        })
        .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), state.entered.notified()).await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(gate.is_closed());
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
    assert!(
        crate::tests::observe_provider(&ws, ProviderReadKind::Scan, async |operation| ws
            .scan("pilot", &SnapshotOptions::default(), operation)
            .await)
        .await
        .is_err()
    );
    assert_eq!(state.factories.load(Ordering::Relaxed), 1);
    let pending = ws.collection_admission_status().await.unwrap();
    let id = pending.observation_id.unwrap();
    assert!(ws.acknowledge_collection_quiescence("wrong").await.is_err());
    assert!(gate.is_closed());
    state.stop_snapshot.store(false, Ordering::Relaxed);
    ws.acknowledge_collection_quiescence(&id).await.unwrap();
    let report = crate::tests::observe_provider(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("pilot", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();
    assert_eq!(report.snapshot.connection, "pilot");
    assert_eq!(state.factories.load(Ordering::Relaxed), 2);
}
#[tokio::test]
async fn a_failed_optional_read_keeps_the_rest_of_the_report_and_leaves_scanning_available() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    state.changes_denied.store(true, Ordering::Relaxed);
    let ws = configured(home.path(), &state);
    let gate = ws.source_gate_for("pilot");
    let report = crate::tests::observe_provider(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("pilot", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();
    assert!(report.snapshot.notes.iter().any(|note| note.collector == "changes"));
    assert!(!report.findings.is_empty());
    assert_eq!(ws.reports().latest("pilot", Default::default()).unwrap().unwrap().snapshot.id, report.snapshot.id);
    assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
    assert!(!gate.is_closed());
}

#[tokio::test]
async fn uncertain_enrichment_cannot_save_a_successful_report_or_clear_source_ownership() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    state.poison_enrichment.store(true, Ordering::Relaxed);
    let ws = configured(home.path(), &state);
    assert!(
        crate::tests::observe_provider(&ws, ProviderReadKind::Scan, async |operation| ws
            .scan("pilot", &SnapshotOptions::default(), operation)
            .await)
        .await
        .is_err()
    );
    assert!(ws.reports().latest("pilot", Default::default()).unwrap().is_none());
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
}
#[tokio::test]
async fn a_confirmed_scan_releases_admission_before_offline_report_work() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let gate = ws.source_gate_for("pilot");
    let result = crate::tests::observe_provider(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("pilot", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();
    assert!(!result.snapshot.tables.is_empty());
    assert!(!gate.is_closed());
    assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
    crate::tests::observe_provider(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("pilot", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();
    assert_eq!(state.factories.load(Ordering::Relaxed), 2);
}

struct BlockingAnalysis {
    entered: tokio::sync::Notify,
    released: std::sync::Mutex<bool>,
    wake: std::sync::Condvar,
}
impl culprit_core::Check for BlockingAnalysis {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, _engines: culprit_model::CheckEngines<'_>) -> culprit_model::finding::CheckInfo {
        culprit_model::finding::CheckInfo {
            id: culprit_model::CheckId::parse("test.offline-analysis").expect("declared check ID"),
            title: "offline fixture".into(),
            description: "blocks offline analysis".into(),
            category: culprit_model::finding::Category::Configuration,
            engines: vec![engine_ids::POSTGRES],
            requires: vec![],
        }
    }
    fn run_in(
        &self,
        _: &Snapshot,
        _engine: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<culprit_core::Finding> {
        self.entered.notify_one();
        let release = self.released.lock().unwrap();
        let _ =
            self.wake.wait_timeout_while(release, std::time::Duration::from_secs(5), |released| !*released).unwrap();
        vec![]
    }
}
#[tokio::test]
async fn offline_analysis_neither_holds_native_admission_nor_opens_database_sessions() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let analysis = Arc::new(BlockingAnalysis {
        entered: tokio::sync::Notify::new(),
        released: std::sync::Mutex::new(false),
        wake: std::sync::Condvar::new(),
    });
    let ws = Arc::new(configured(home.path(), &state).with_check(analysis.clone()));
    let scanning = ws.clone();
    let task = tokio::spawn(async move {
        crate::tests::observe_provider(&scanning, ProviderReadKind::Scan, async |operation| {
            scanning.scan("pilot", &SnapshotOptions::default(), operation).await
        })
        .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(3), analysis.entered.notified()).await.unwrap();
    assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
    let error = ws
        .collect_once(
            &ws.connections().select("pilot").unwrap(),
            request(),
            &home.path().join("during-analysis"),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.code,
        ErrorCode::Unsupported,
        "a fresh factory is reached; the completed scan no longer owns native admission"
    );
    assert_eq!(state.factories.load(Ordering::Relaxed), 2);
    *analysis.released.lock().unwrap() = true;
    analysis.wake.notify_all();
    task.await.unwrap().unwrap();
    assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn unsettled_scan_also_blocks_automatic_live_probe_and_progress_before_provider_creation() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    state.poison_snapshot.store(true, Ordering::Relaxed);
    let ws = configured(home.path(), &state);
    assert!(
        crate::tests::observe_provider(&ws, ProviderReadKind::Scan, async |operation| ws
            .scan("pilot", &SnapshotOptions::default(), operation)
            .await)
        .await
        .is_err()
    );
    assert!(ws.execution().live(&ws.connections().select("pilot").unwrap()).await.is_err());
    assert!(
        crate::tests::observe_provider(&ws, ProviderReadKind::Probe, async |operation| ws
            .connections()
            .probe(crate::ProbeRequest::Saved("pilot"), operation)
            .await)
        .await
        .is_err()
    );
    assert!(ws.execution().query_progress(&ws.connections().select("pilot").unwrap(), "42", false).await.is_err());
    assert!(ws.execution().wait_sample(&ws.connections().select("pilot").unwrap(), 1).await.is_err());
    assert_eq!(state.factories.load(Ordering::Relaxed), 1);
}
#[tokio::test]
async fn an_untyped_observation_timeout_cannot_clear_native_ownership() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    state.live_timeout.store(true, Ordering::Relaxed);
    let ws = configured(home.path(), &state);
    let error = ws.execution().live(&ws.connections().select("pilot").unwrap()).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
    assert!(
        crate::tests::observe_provider(&ws, ProviderReadKind::Scan, async |operation| ws
            .scan("pilot", &SnapshotOptions::default(), operation)
            .await)
        .await
        .is_err()
    );
    assert_eq!(state.factories.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn admission_preserves_the_original_route_of_each_probe_kind() {
    use crate::ProviderReadObservation;
    use culprit_protocol::{ConnectionTestKind, SourceAdmissionRoute};
    for variant in 0..4 {
        let home = tempfile::tempdir().unwrap();
        let state = Arc::new(State::default());
        let ws = configured(home.path(), &state);
        let id = culprit_admission::observation_identity().unwrap().observation_id;
        let owner = ProviderReadObservation::begin(id.clone(), ProviderReadKind::Probe).unwrap();
        let association = match variant {
            0 => SourceAdmissionRoute::SavedConnection { name: "pilot".into() },
            1 => SourceAdmissionRoute::UnsavedConnectionTest { invocation_id: id.clone() },
            2 => SourceAdmissionRoute::SavedConnectionTest { name: "pilot".into(), test: ConnectionTestKind::Settings },
            _ => SourceAdmissionRoute::SavedConnectionTest { name: "pilot".into(), test: ConnectionTestKind::Ssh },
        };
        let connections = ws.connections();
        let saved = connections.saved_route("pilot").unwrap();
        let route = match &association {
            SourceAdmissionRoute::SavedConnection { .. } => OperationRoute::saved(&saved),
            SourceAdmissionRoute::SavedConnectionTest { test, .. } => OperationRoute::Saved {
                route: &saved,
                test: Some(*test),
                transport: RecoveryTransport::Direct { draft: *test == ConnectionTestKind::Ssh },
            },
            SourceAdmissionRoute::UnsavedConnectionTest { invocation_id } => {
                OperationRoute::Draft { invocation_id: invocation_id.clone() }
            }
        };
        let operation = connections.begin_source_operation(&route, None, owner.operation().unwrap()).await.unwrap();
        let started = ws.collection_admission_status().await.unwrap();
        assert_eq!(started.route, Some(association.clone()));
        assert_eq!(started.observation_id, Some(id));
        assert!(started.source_quiescence_required);
        let attempt = owner.finish_call(Ok(operation.finish_call(Ok(42), SourceShutdown::Quiescent).await));
        assert_eq!(attempt.acquisition().unwrap().route, Some(association));
        assert_eq!(
            attempt.acquisition().unwrap().native_disposition,
            culprit_protocol::provider_observation::ProviderReadDisposition::NotStarted
        );
        assert_eq!(attempt.into_result().unwrap(), 42);
        assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
        assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    }
}
#[tokio::test]
async fn canceled_normal_probe_owner_cannot_claim_quiet_from_a_finished_reader_snapshot() {
    use crate::ProviderReadObservation;
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let gate = ws.source_gate_for("pilot");
    let id = culprit_admission::observation_identity().unwrap().observation_id;
    let owner = ProviderReadObservation::begin(id, ProviderReadKind::Probe).unwrap();
    let context = owner.context();
    let connections = ws.connections();
    let saved = connections.saved_route("pilot").unwrap();
    let mut operation = connections.source_operation_on(&saved, owner.operation().unwrap()).await.unwrap();
    operation.native_started();
    let reader = context.reader(engine_ids::POSTGRES);
    reader.finish(SourceShutdown::Quiescent);
    drop(operation);
    let attempt = owner.finish::<()>(Err(CollectionStop::Cancelled.error()));
    assert_eq!(
        attempt.acquisition().unwrap().native_disposition,
        culprit_protocol::provider_observation::ProviderReadDisposition::Unconfirmed
    );
    assert!(gate.is_closed());
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
    assert_eq!(
        CollectionStop::from_error(&attempt.into_result().unwrap_err()),
        CollectionStop::CancellationUnconfirmed
    );
}
#[tokio::test]
async fn normal_probe_retains_original_failure_when_the_real_owner_refuses_shutdown() {
    use crate::ProviderReadObservation;
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let gate = ws.source_gate_for("pilot");
    let id = culprit_admission::observation_identity().unwrap().observation_id;
    let owner = ProviderReadObservation::begin(id, ProviderReadKind::Probe).unwrap();
    let connections = ws.connections();
    let saved = connections.saved_route("pilot").unwrap();
    let mut operation = connections.source_operation_on(&saved, owner.operation().unwrap()).await.unwrap();
    operation.native_started();
    let original = CollectionStop::ByteLimit.error().with_hint("private original error hint");
    let expected = serde_json::to_value(&original).unwrap();
    let attempt = owner.finish_call(Ok(operation.finish_call::<()>(Err(original), SourceShutdown::Unconfirmed).await));
    assert_eq!(
        serde_json::to_value(attempt.original().expect("materialized original result").as_ref().unwrap_err()).unwrap(),
        expected
    );
    assert_eq!(attempt.acquisition().unwrap().original_failure.as_ref().unwrap().stop, Some(CollectionStop::ByteLimit));
    assert_eq!(
        attempt.acquisition().unwrap().finalization_failure.as_ref().unwrap().stop,
        Some(CollectionStop::CancellationUnconfirmed)
    );
    assert!(gate.is_closed());
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
}
#[tokio::test]
async fn successful_native_probe_value_is_retained_when_durable_finalization_fails() {
    use crate::ProviderReadObservation;
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let gate = ws.source_gate_for("pilot");
    let id = culprit_admission::observation_identity().unwrap().observation_id;
    let owner = ProviderReadObservation::begin(id, ProviderReadKind::Probe).unwrap();
    let connections = ws.connections();
    let saved = connections.saved_route("pilot").unwrap();
    let mut operation = connections.source_operation_on(&saved, owner.operation().unwrap()).await.unwrap();
    operation.native_started();
    std::fs::create_dir(ws.route_admission_path("pilot").join(".state.json.new")).unwrap();
    let attempt = owner.finish_call(Ok(operation.finish_call(Ok(42), SourceShutdown::Quiescent).await));
    assert_eq!(attempt.original().expect("materialized original result").as_ref().unwrap(), &42);
    assert_eq!(
        attempt.acquisition().unwrap().native_disposition,
        culprit_protocol::provider_observation::ProviderReadDisposition::Quiescent
    );
    assert_eq!(attempt.acquisition().unwrap().original_failure, None);
    assert_eq!(
        attempt.acquisition().unwrap().finalization_failure.as_ref().unwrap().stop,
        Some(CollectionStop::StorageFailed)
    );
    assert!(!gate.is_closed());
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
    assert_eq!(CollectionStop::from_error(&attempt.into_result().unwrap_err()), CollectionStop::StorageFailed);
}

#[tokio::test]
async fn scan_does_not_open_a_replacement_while_queued() {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let gate = ws.source_gate_for("pilot");
    let permit = gate.acquire().await.unwrap();
    let observation = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
    let options = SnapshotOptions::default();
    let scan = ws.scan("pilot", &options, observation.operation().unwrap());
    tokio::pin!(scan);
    poll_fn(|cx| {
        assert!(scan.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    let (replacement, _) = ws
        .connections()
        .replace(NewConnection {
            name: "pilot".into(),
            input: "postgres://reader@replacement.example.test/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    drop(permit);
    let result = observation.finish_call(scan.await).into_result();
    assert_eq!(state.factories.load(Ordering::SeqCst), 0, "replacement provider opened");
    assert!(result.is_err());
    assert!(ws.reports().history(&replacement.name).unwrap().reports.is_empty());
}

#[tokio::test]
async fn a_queued_saved_read_cannot_open_an_alias_replacement() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let gate = ws.source_gate_for("pilot");
    let permit = gate.acquire().await.unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    BEFORE_SOURCE_GATE.set(Some(entered.clone()));
    let connections = ws.connections();
    let saved = connections.saved_route("pilot").unwrap();
    let mut reading = Box::pin(tokio::time::timeout(
        std::time::Duration::from_secs(60),
        connections.observed_provider_at_route_in(&saved, ws.roster()),
    ));
    tokio::select! {
        _ = entered.notified() => {}
        _ = &mut reading => panic!("read did not reach the held source gate"),
    }
    ws.connections().remove("pilot").unwrap().report_retirement.unwrap();
    add_pilot(&ws);
    drop(permit);
    let error = reading.await.expect("read did not settle").err().expect("replacement was opened");
    assert_same_refusal(error, &culprit_protocol::SessionActionTarget::changed(), "queued saved read");
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn a_scoped_scan_held_at_the_source_gate_cannot_start_after_revocation() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let read = ws.agent_read("pilot").unwrap();
    let gate = ws.source_gate_for("pilot");
    let permit = gate.acquire().await.unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    BEFORE_SOURCE_GATE.set(Some(entered.clone()));
    let observation = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
    let options = SnapshotOptions::default();
    let mut scan = Box::pin(tokio::time::timeout(
        std::time::Duration::from_secs(60),
        read.scan(&options, observation.operation().unwrap()),
    ));
    tokio::select! {
        _ = entered.notified() => {}
        _ = &mut scan => panic!("the scan did not reach the held source gate"),
    }
    ws.set_agent_access("pilot", crate::AgentAccess::Off).unwrap();
    drop(permit);
    let error = scan.await.expect("the scan did not settle").err().unwrap();
    assert_same_refusal(error, &crate::store::connection_not_found("pilot"), "queued scan");
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[test]
fn lint_cache_does_not_hide_disputed_report_ownership() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = workspace_with_roster(
        home.path(),
        &state,
        culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap(),
    );
    add_pilot(&ws);
    ws.store.update("pilot", |row| row.id = "pilot".into()).unwrap();
    let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let roster = ws.roster();
    let owner = roster.require(&engine_ids::POSTGRES).unwrap();
    let report = culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap();
    let path = ws.paths().reports_dir("pilot");
    crate::reports::save(&path, &report).unwrap();
    ws.lint_sql(&ws.connections().select("pilot").unwrap(), "SELECT 1").unwrap();
    let connections = ws.connections();
    let chosen = connections.select("pilot").unwrap();
    let file = ws.paths().connections_file();
    let original = std::fs::read_to_string(&file).unwrap();
    let row = original.split("[connections.pilot]\n").nth(1).unwrap();
    std::fs::write(&file, format!("{original}\n[connections.duplicate]\n{row}")).unwrap();

    let result = ws.lint_sql(&chosen, "SELECT 1");
    assert_eq!(result.unwrap_err().code, ErrorCode::InvalidInput);
}

#[test]
fn saved_lint_publishes_only_an_admitted_snapshot_under_its_current_route() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let report = crate::fixture_admission::analyze_fixture(snapshot);
    let directory = ws.reports().directory("pilot").unwrap();
    crate::reports::save(&directory, &report).unwrap();
    let path = directory.join(format!("{}.json", report.snapshot.id));
    let bytes = std::fs::read(&path).unwrap();
    let mut foreign: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    foreign["snapshot"]["server"]["engine"] = serde_json::json!("mysql");
    std::fs::write(&path, serde_json::to_vec(&foreign).unwrap()).unwrap();

    let lint = || ws.lint_sql(&ws.connections().select("pilot").unwrap(), "ALTER TABLE orders DROP COLUMN status");
    assert!(lint().is_err());
    assert!(ws.lint_cache.lock().unwrap().is_none());
    std::fs::write(&path, &bytes).unwrap();
    assert!(lint().is_ok());
    assert!(ws.lint_cache.lock().unwrap().take().is_some());

    let store = crate::store::Store::new(ws.paths());
    crate::AFTER_LINT_LOAD.set(Some(Box::new(move || {
        store.update("pilot", |row| row.id = "replacement".into()).unwrap();
    })));
    assert!(lint().is_err());
    assert!(ws.lint_cache.lock().unwrap().is_none());
}

#[test]
fn a_saved_report_refuses_an_invalid_selection_before_engine_admission() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let full = configured(home.path(), &state);
    let narrow = workspace_with_roster(
        home.path(),
        &state,
        culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap(),
    );
    let directory = full.reports().directory("pilot").unwrap();
    let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let report = crate::fixture_admission::analyze_fixture(snapshot);
    crate::reports::save(&directory, &report).unwrap();
    std::fs::write(directory.join(format!("{}.json", report.snapshot.id)), b"[").unwrap();

    for selected in ["../malformed", report.snapshot.id.as_str()] {
        let full = full.agent_read("pilot").unwrap().report(None, Some(selected)).unwrap_err();
        let narrow = narrow.agent_read("pilot").unwrap().report(None, Some(selected)).unwrap_err();
        assert_same_refusal(narrow, &full, "saved report structure");
    }
}

#[tokio::test]
async fn displayed_endpoint_binds_cached_reports_and_first_scan_before_provider_setup() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let original = ws.connections().get("pilot").unwrap();
    ws.connections().rename("pilot", "moved").unwrap();
    add_pilot(&ws);
    let current = ws.connections().get("pilot").unwrap();
    let saved: culprit_core::Report =
        serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
    crate::reports::save_for_connection(&ws, "pilot", &saved).unwrap();
    let id = saved.snapshot.id.as_str();
    let connections = ws.connections();
    for selection in
        [crate::ReportTarget::Latest(crate::ReportOptions::window(Some(10080))), crate::ReportTarget::Exact(id)]
    {
        let refusal = connections.displayed_target("pilot", &original.preference_scope).err().unwrap();
        assert_eq!(CollectionStop::from_error(&refusal), CollectionStop::SourceChanged);
        let selected = connections.displayed_target("pilot", &current.preference_scope).unwrap();
        let report = ws.report_for_target(&selected, selection).unwrap().unwrap();
        assert_eq!(report.snapshot.id, id);
    }
    let (attempt, retry) = match connections.displayed_target("pilot", &original.preference_scope) {
        Ok(selected) => ws.observed_scan_for(&selected, &SnapshotOptions::default(), None).await.unwrap(),
        Err(error) => (ws.failed_scan_attempt(error).unwrap(), None),
    };
    let culprit_core::ObservedScanAttempt::Failed { error, .. } = attempt else {
        panic!("a replaced alias must refuse before provider setup");
    };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert!(retry.is_none());

    let refusal = ws.connections().displayed_target("pilot", &original.preference_scope).err().unwrap();
    assert_eq!(CollectionStop::from_error(&refusal), CollectionStop::SourceChanged);
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
}

#[test]
fn an_ssh_retarget_hides_only_the_interactive_cache_and_card_until_the_first_scan() {
    let home = tempfile::tempdir().unwrap();
    let ws = configured(home.path(), &Arc::new(State::default()));
    let saved: culprit_core::Report =
        serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
    crate::reports::save_for_connection(&ws, "pilot", &saved).unwrap();
    let connections = ws.connections();
    let id = connections.id("pilot").unwrap();
    let original = connections.get("pilot").unwrap();
    assert_eq!(original.last_report.as_ref().unwrap().id, saved.snapshot.id);
    assert!(serde_json::to_value(&original.last_report).unwrap().get("_culprit_owner").is_none());

    let ssh = culprit_protocol::connection::SshConfig {
        destination: "reader@bastion.example".into(),
        port: None,
        identity_file: None,
    };
    let changed = connections.set_ssh("pilot", Some(ssh)).unwrap();
    assert_eq!(connections.id("pilot").unwrap(), id);
    assert_ne!(original.preference_scope, changed.preference_scope);
    assert!(changed.last_report.is_none());
    assert!(connections.list().unwrap()[0].last_report.is_none());
    let read = |target| {
        let connections = ws.connections();
        let selected = connections.displayed_target("pilot", &changed.preference_scope)?;
        ws.report_for_target(&selected, target)
    };
    let window = crate::ReportTarget::Latest(crate::ReportOptions::window(Some(10080)));
    assert!(read(crate::ReportTarget::default()).unwrap().is_none());
    assert!(read(window).unwrap().is_none());

    let refusal = read(crate::ReportTarget::Exact(&saved.snapshot.id)).unwrap_err();
    assert!(crate::agent::AgentRead::report_scope_denied(&refusal));
    let refusal = ws.agent_read("pilot").unwrap().report(None, None).unwrap_err();
    assert!(crate::agent::AgentRead::report_scope_denied(&refusal));
    assert!(ws.reports().latest("pilot", crate::ReportOptions::default()).is_err());

    // The pointer is a hint. Forging it cannot authorize replay from a different owner.
    let directory = ws.reports().directory("pilot").unwrap();
    let latest = directory.join("latest.json");
    let mut previous: serde_json::Value = serde_json::from_slice(&std::fs::read(&latest).unwrap()).unwrap();
    let current = connections.saved_route("pilot").unwrap();
    previous["_culprit_owner"] = crate::reports::report_route(&current.stored).unwrap().into();
    std::fs::write(&latest, serde_json::to_vec(&previous).unwrap()).unwrap();
    let refusal = read(crate::ReportTarget::default()).unwrap_err();
    assert!(crate::agent::AgentRead::report_scope_denied(&refusal));

    crate::reports::save_for_connection(&ws, "pilot", &saved).unwrap();
    assert_eq!(connections.get("pilot").unwrap().last_report.unwrap().id, saved.snapshot.id);
    assert_eq!(read(window).unwrap().unwrap().snapshot.id, saved.snapshot.id);
}

#[test]
fn rotating_only_the_ssh_identity_preserves_preferences_but_detaches_the_previous_report() {
    let home = tempfile::tempdir().unwrap();
    let ws = configured(home.path(), &Arc::new(State::default()));
    let connections = ws.connections();
    let set_identity = |file: &str| {
        let ssh = culprit_protocol::connection::SshConfig {
            destination: "reader@bastion.example".into(),
            port: Some(2222),
            identity_file: Some(home.path().join(file).to_string_lossy().into_owned()),
        };
        connections.set_ssh("pilot", Some(ssh)).unwrap()
    };
    let original = set_identity("old-key");
    let saved: culprit_core::Report =
        serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
    crate::reports::save_for_connection(&ws, "pilot", &saved).unwrap();
    let id = saved.snapshot.id.as_str();
    let path = crate::reports::report_path(&ws.reports().directory("pilot").unwrap(), id).unwrap();
    assert_eq!(connections.get("pilot").unwrap().last_report.unwrap().id, id);

    let rotated = set_identity("new-key");
    assert_eq!(rotated.preference_scope, original.preference_scope);
    assert!(rotated.last_report.is_none());
    assert!(connections.get("pilot").unwrap().last_report.is_none());
    let read = |target| {
        let connections = ws.connections();
        let selected = connections.displayed_target("pilot", &rotated.preference_scope)?;
        ws.report_for_target(&selected, target)
    };
    assert!(read(crate::ReportTarget::default()).unwrap().is_none());
    let refusal = read(crate::ReportTarget::Exact(id)).unwrap_err();
    assert!(crate::agent::AgentRead::report_scope_denied(&refusal));
    let refusal = ws.agent_read("pilot").unwrap().report(None, Some(id)).unwrap_err();
    assert!(crate::agent::AgentRead::report_scope_denied(&refusal));
    assert_eq!(crate::reports::load(&path).unwrap().snapshot.id, id);
}

#[test]
fn a_latest_pointer_without_an_owner_never_borrows_ownership_from_the_report() {
    let home = tempfile::tempdir().unwrap();
    let ws = configured(home.path(), &Arc::new(State::default()));
    let saved: culprit_core::Report =
        serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
    crate::reports::save_for_connection(&ws, "pilot", &saved).unwrap();
    let current = ws.connections().get("pilot").unwrap();
    let read = |target| {
        let connections = ws.connections();
        let selected = connections.displayed_target("pilot", &current.preference_scope)?;
        ws.report_for_target(&selected, target)
    };
    assert_eq!(current.last_report.unwrap().id, saved.snapshot.id);
    assert_eq!(read(crate::ReportTarget::default()).unwrap().unwrap().snapshot.id, saved.snapshot.id);

    let directory = ws.reports().directory("pilot").unwrap();
    let latest = directory.join("latest.json");
    let mut pointer: serde_json::Value = serde_json::from_slice(&std::fs::read(&latest).unwrap()).unwrap();
    pointer.as_object_mut().unwrap().remove("_culprit_owner").unwrap();
    std::fs::write(&latest, serde_json::to_vec(&pointer).unwrap()).unwrap();
    assert!(ws.connections().get("pilot").unwrap().last_report.is_none());
    assert!(read(crate::ReportTarget::default()).unwrap().is_none());
    let exact = crate::ReportTarget::Exact(&saved.snapshot.id);
    assert_eq!(read(exact).unwrap().unwrap().snapshot.id, saved.snapshot.id);

    // A standalone write stays available to explicit readers, without advertising a saved route.
    crate::reports::save(&directory, &saved).unwrap();
    assert!(ws.connections().get("pilot").unwrap().last_report.is_none());
    assert!(read(crate::ReportTarget::default()).unwrap().is_none());
    assert!(read(exact).unwrap().is_some());
    let detached = ws.reports().latest("pilot", Default::default()).unwrap().unwrap();
    assert_eq!(detached.snapshot.id, saved.snapshot.id);

    // A missing hint is a cache miss even if the underlying document is unreadable.
    std::fs::write(crate::reports::report_path(&directory, &saved.snapshot.id).unwrap(), b"{").unwrap();
    assert!(read(crate::ReportTarget::default()).unwrap().is_none());
    assert!(read(exact).is_err());
}

#[test]
fn a_replacement_between_saved_route_selection_and_replay_cannot_publish_the_old_report() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let original = ws.connections().get("pilot").unwrap();
    let saved: culprit_core::Report =
        serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
    crate::reports::save_for_connection(&ws, "pilot", &saved).unwrap();
    let writer = workspace(home.path(), &state);
    crate::connection::route_change_test::change_once(move || {
        writer.connections().rename("pilot", "moved").unwrap();
        add_pilot(&writer);
    });

    let connections = ws.connections();
    let selected = connections.displayed_target("pilot", &original.preference_scope).unwrap();
    let refusal = ws.report_for_target(&selected, crate::ReportTarget::Exact(&saved.snapshot.id)).unwrap_err();
    assert_eq!(refusal.detail, Some(culprit_model::error::ErrorDetail::SessionActionChanged));
    assert_ne!(ws.connections().get("pilot").unwrap().preference_scope, original.preference_scope);
}

#[test]
fn a_saved_report_selection_requires_its_granted_owner_and_target() {
    let home = tempfile::tempdir().unwrap();
    let ws = configured(home.path(), &Arc::new(State::default()));
    let own: culprit_core::Report =
        serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
    let id = own.snapshot.id.as_str();
    let finding = own.findings[0].id.as_str();
    let select = |read: &crate::agent::AgentRead<'_>| {
        read.select_report_finding(None, Some(id), finding, culprit_model::error::Error::not_found("fixture finding"))
    };

    let store = crate::store::Store::new(ws.paths());
    let mut other = store.get("pilot").unwrap();
    other.id = crate::store::new_connection_id().unwrap();
    other.host = "other.example.test".into();
    store.put("other", other).unwrap();
    crate::reports::save_for_connection(&ws, "other", &own).unwrap();
    let from = ws.reports().directory("other").unwrap();
    let to = ws.reports().directory("pilot").unwrap();
    crate::private_fs::create_dir(&to).unwrap();
    std::fs::copy(from.join(format!("{id}.json")), to.join(format!("{id}.json"))).unwrap();
    crate::agent::REPORT_SELECTIONS.set(0);
    assert_same_refusal(
        select(&ws.agent_read("pilot").unwrap()).unwrap_err(),
        &crate::store::connection_not_found("pilot"),
        "copied report",
    );
    assert_eq!(crate::agent::REPORT_SELECTIONS.get(), 0);

    crate::reports::save_for_connection(&ws, "pilot", &own).unwrap();
    assert!(select(&ws.agent_read("pilot").unwrap()).unwrap().is_some());
    ws.connections().rename("pilot", "renamed").unwrap();
    assert!(select(&ws.agent_read("renamed").unwrap()).unwrap().is_some());
    store.update("renamed", |row| row.host = "replacement.example.test".into()).unwrap();
    assert_same_refusal(
        select(&ws.agent_read("renamed").unwrap()).unwrap_err(),
        &crate::store::connection_not_found("renamed"),
        "retargeted row",
    );
    assert_eq!(crate::agent::REPORT_SELECTIONS.get(), 2);
}

#[test]
fn format_63_and_atomic_owned_replacements_are_readable_under_the_same_grant() {
    let home = tempfile::tempdir().unwrap();
    let ws = configured(home.path(), &Arc::new(State::default()));
    let mut report: culprit_core::Report =
        serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
    let id = report.snapshot.id.clone();
    let directory = ws.reports().directory("pilot").unwrap();
    let read = ws.agent_read("pilot").unwrap();
    let read_exact = || read.report(None, Some(&id)).unwrap().unwrap().snapshot.taken_at;
    let original_time = report.analysis_input().taken_at.clone();

    crate::reports::save(&directory, &report).unwrap();
    assert_eq!(read_exact(), original_time);
    assert!(read.report(None, None).unwrap().is_some());
    crate::reports::save_for_connection(&ws, "pilot", &report).unwrap();
    assert_eq!(read_exact(), original_time);

    let path = directory.join(format!("{id}.json"));
    let original_bytes = std::fs::read(&path).unwrap();
    report.evidence = None;
    report.snapshot.taken_at = "2026-12-01T10:00:00Z".into();
    crate::reports::FAIL_REPORT_WRITE.replace(Some(path.clone()));
    let failed = crate::reports::save_for_connection(&ws, "pilot", &report);
    crate::reports::FAIL_REPORT_WRITE.replace(None);
    assert_eq!(failed.unwrap_err().message, "fixture report write failed");
    assert_eq!(std::fs::read(&path).unwrap(), original_bytes);
    assert_eq!(read_exact(), original_time);

    crate::reports::save_for_connection(&ws, "pilot", &report).unwrap();
    assert_eq!(read_exact(), report.snapshot.taken_at);
}

#[test]
fn report_selection_never_enters_after_a_concurrent_revocation() {
    let home = tempfile::tempdir().unwrap();
    let ws = configured(home.path(), &Arc::new(State::default()));
    let report: culprit_core::Report =
        serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
    crate::reports::save_for_connection(&ws, "pilot", &report).unwrap();
    let store = crate::store::Store::new(ws.paths());
    crate::agent::REPORT_SELECTIONS.set(0);
    crate::agent::BEFORE_REPORT_SELECTION.set(Some(Box::new(move || {
        std::thread::spawn(move || {
            store.update("pilot", |row| row.agent = Some(crate::AgentAccess::Off)).unwrap();
        })
        .join()
        .unwrap();
    })));
    let error = ws
        .agent_read("pilot")
        .unwrap()
        .select_report_finding(
            None,
            Some(&report.snapshot.id),
            &report.findings[0].id,
            culprit_model::error::Error::not_found("fixture finding"),
        )
        .unwrap_err();
    assert_same_refusal(error, &crate::store::connection_not_found("pilot"), "revoked before selection");
    assert_eq!(crate::agent::REPORT_SELECTIONS.get(), 0);
}

#[tokio::test]
async fn stale_plan_grant_does_not_open_the_replacement_provider() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let read = ws.agent_read("pilot").unwrap();
    *state.plan.lock().unwrap() = Some(
        crate::fixture_admission::parse_plan_fixture(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#)
            .unwrap(),
    );
    ws.connections()
        .replace(NewConnection {
            name: "pilot".into(),
            input: "postgres://reader@replacement.example.test/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    assert_ne!(ws.connections().id("pilot").unwrap(), read.local_capture_route().id);

    let result = read.query_plan("orders", Some("current")).await;
    assert_eq!(state.factories.load(Ordering::SeqCst), 0, "replacement provider opened");
    assert_eq!(result.unwrap_err().code, ErrorCode::NotFound);
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn linking_a_discovered_log_supplies_the_scan_successor_but_a_later_edit_refuses() {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };

    for concurrent_edit in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let ws = provisioned_workspace(home.path(), culprit_portable_roster::builtin_roster());
        let file = home.path().join("orders.sqlite3");
        std::fs::write(&file, b"").unwrap();
        ws.connections()
            .add(NewConnection {
                name: "orders".into(),
                input: file.to_string_lossy().into_owned().into(),
                engine: Some(engine_ids::SQLITE),
                auth: Some(AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        let route = ws.connections().saved_route("orders").unwrap();
        let log = home.path().join("orders.jsonl");
        std::fs::write(&log, br#"{"sql":"SELECT 1","ms":1}"#).unwrap();
        let observation = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
        let gate = ws.source_gate_for("orders");
        let permit = gate.acquire().await.unwrap();
        let options = SnapshotOptions::default();
        let scan = ws.scan_on(&route, &options, observation.operation().unwrap());
        tokio::pin!(scan);
        poll_fn(|cx| {
            assert!(scan.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let successor = ws.connections().saved_route("orders").unwrap();
        assert_eq!(successor.stored.id, route.stored.id);
        assert_ne!(successor.stored.generation, route.stored.generation);
        assert_eq!(successor.stored.query_log.as_deref(), log.to_str());
        if concurrent_edit {
            ws.connections().set_environment("orders", culprit_model::Environment::Production).unwrap();
        }
        drop(permit);
        let result = observation.finish_call(scan.await).into_result();
        let history = ws.reports().history("orders").unwrap();
        if concurrent_edit {
            assert!(result.is_err());
            assert!(history.reports.is_empty());
        } else {
            assert_eq!(history.reports[0].id, result.unwrap().snapshot.id);
            ws.connections().require_current_route(&successor).unwrap();
        }
    }
}

fn assert_same_refusal(actual: Error, expected: &Error, entry: &str) {
    assert_eq!(actual.detail, expected.detail, "{entry}: typed detail");
    assert_eq!(serde_json::to_value(actual).unwrap(), serde_json::to_value(expected).unwrap(), "{entry}: public error");
}

#[tokio::test]
async fn downgrading_query_access_during_classification_refuses_the_read() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    ws.set_agent_access("pilot", crate::AgentAccess::Query).unwrap();
    let mut route = ws.connections().agent_route("pilot").unwrap();
    route.require_query();
    state.pause_classification.store(true, Ordering::Release);
    let execution = ws.execution();
    let read = execution.read_on(&route, "SELECT 1", 1, false);
    tokio::pin!(read);
    tokio::select! {
        _ = state.classification_entered.notified() => {}
        _ = &mut read => panic!("read finished before classification was released"),
    }
    ws.set_agent_access("pilot", crate::AgentAccess::Stats).unwrap();
    state.classification_release.notify_one();
    assert_same_refusal(read.await.unwrap_err(), &crate::store::connection_not_found("pilot"), "read");
    assert_eq!(state.reads.load(Ordering::Acquire), 0);
}

struct RevokeDuringAnalysis(crate::store::Store);

impl culprit_core::Check for RevokeDuringAnalysis {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, _: culprit_model::CheckEngines<'_>) -> culprit_model::finding::CheckInfo {
        culprit_model::finding::CheckInfo {
            id: culprit_model::CheckId::parse("fixture.revoke").expect("declared check ID"),
            title: "Revoke access".into(),
            category: culprit_model::finding::Category::Configuration,
            engines: vec![engine_ids::POSTGRES],
            requires: Vec::new(),
            description: "Revokes the saved route during analysis.".into(),
        }
    }

    fn run_in(
        &self,
        _: &Snapshot,
        _: culprit_model::engine_access::EngineAccess,
        _: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<culprit_core::Finding> {
        self.0.update("pilot", |row| row.agent = Some(crate::AgentAccess::Off)).unwrap();
        Vec::new()
    }
}

#[tokio::test]
async fn revoking_access_during_analysis_does_not_publish_a_report() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let store = crate::store::Store::new(ws.paths());
    let ws = ws.with_check(Arc::new(RevokeDuringAnalysis(store)));
    let route = ws.connections().agent_route("pilot").unwrap();
    let directory = ws.paths().reports_dir(&route.stored.id);
    let observation = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
    let result = ws.scan_on(&route, &SnapshotOptions::default(), observation.operation().unwrap()).await;
    assert_same_refusal(
        observation.finish_call(result).into_result().unwrap_err(),
        &crate::store::connection_not_found("pilot"),
        "scan",
    );
    assert_eq!(state.factories.load(Ordering::Relaxed), 1);
    assert!(crate::reports::report_ids(&directory).unwrap().is_empty());
    assert!(!directory.exists());
}

#[tokio::test]
async fn captured_tool_reads_refuse_changed_and_reassigned_rows() {
    for replace in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let state = Arc::new(State::default());
        let ws = configured(home.path(), &state);
        let source = ws.agent_read("pilot").unwrap();
        if replace {
            ws.connections()
                .replace(NewConnection {
                    name: "pilot".into(),
                    input: "postgres://reader@replacement.example.test/demo".into(),
                    auth: Some(AuthKind::NONE),
                    ..Default::default()
                })
                .unwrap();
        } else {
            ws.connections().set_environment("pilot", culprit_model::Environment::Production).unwrap();
        }
        let hidden = crate::store::connection_not_found("pilot");
        let observation = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
        let scan = source.scan(&SnapshotOptions::default(), observation.operation().unwrap()).await;
        assert_same_refusal(scan.err().unwrap(), &hidden, "scan");
        assert_same_refusal(source.verify(&[]).await.err().unwrap(), &hidden, "verify");
        assert_same_refusal(source.dashboard(None, true).await.err().unwrap(), &hidden, "dashboard");
        assert_same_refusal(
            source.query_plan("query", Some("plan")).await.err().unwrap(),
            &hidden,
            "query_plan / plan_insights",
        );
        assert_same_refusal(
            source.last_actual_plan("query", Some("plan")).await.err().unwrap(),
            &hidden,
            "last_actual_plan",
        );
        assert_same_refusal(source.changes(&Default::default()).await.err().unwrap(), &hidden, "what_changed");
        assert_same_refusal(source.events(&Default::default()).await.err().unwrap(), &hidden, "events");
        assert_same_refusal(source.cloud_metrics(&Default::default()).await.err().unwrap(), &hidden, "cloud_metrics");
        assert_same_refusal(source.wait_sample(1).await.err().unwrap(), &hidden, "waits");
        assert_same_refusal(source.deadlocks(24.0).await.err().unwrap(), &hidden, "deadlocks");
        assert_same_refusal(source.query_progress("1").await.err().unwrap(), &hidden, "query_progress");
        assert_eq!(state.factories.load(Ordering::Acquire), 0);
        assert!(ws.reports().history("pilot").unwrap().reports.is_empty());
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn scan_and_verify_return_a_grant_for_the_exact_query_log_successor() {
    for verify in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let ws = provisioned_workspace(home.path(), culprit_portable_roster::builtin_roster());
        let path = home.path().join("orders.sqlite3");
        std::fs::write(&path, b"").unwrap();
        ws.connections()
            .add(NewConnection {
                name: "orders".into(),
                input: path.to_string_lossy().into_owned().into(),
                engine: Some(engine_ids::SQLITE),
                auth: Some(AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        let options = SnapshotOptions::default();
        if verify {
            let observation = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
            let baseline = ws.scan("orders", &options, observation.operation().unwrap()).await;
            observation.finish_call(baseline).into_result().unwrap();
        }
        let original = ws.agent_read("orders").unwrap();
        std::fs::write(home.path().join("orders.jsonl"), br#"{"sql":"SELECT 1","ms":1}"#).unwrap();

        let successor = if verify {
            original.verify(&[]).await.unwrap().1
        } else {
            let observation = ws.begin_provider_read(ProviderReadKind::Scan).unwrap();
            let (call, successor) = original.scan(&options, observation.operation().unwrap()).await.unwrap();
            observation.finish_call(call).into_result().unwrap();
            successor
        };
        assert_eq!(successor.local_capture_route().id, original.local_capture_route().id);
        assert_ne!(successor.local_capture_route().generation, original.local_capture_route().generation);
        assert!(original.current_grant().unwrap().is_none());
        assert!(successor.dashboard(None, false).await.is_ok());

        let mut replacement = ws.store.get("orders").unwrap();
        replacement.id = crate::store::new_connection_id().unwrap();
        replacement.agent = Some(crate::AgentAccess::Off);
        ws.store.insert_or_replace("orders", replacement, true).unwrap();
        let hidden = crate::store::connection_not_found("orders");
        assert_same_refusal(successor.dashboard(None, false).await.err().unwrap(), &hidden, "successor");
        assert_same_refusal(
            ws.agent_read("orders").unwrap().dashboard(None, false).await.err().unwrap(),
            &hidden,
            "replacement",
        );
    }
}

#[test]
fn lint_checks_the_saved_owner_even_after_warming_the_cache() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = workspace_with_roster(
        home.path(),
        &state,
        culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap(),
    );
    add_pilot(&ws);
    let id = ws.connections().id("pilot").unwrap();
    let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    crate::reports::save(&ws.paths().reports_dir(&id), &crate::fixture_admission::analyze_fixture(snapshot)).unwrap();

    ws.lint_sql(&ws.connections().select("pilot").unwrap(), "SELECT 1").unwrap();
    ws.store.update("pilot", |row| row.engine = engine_ids::MYSQL).unwrap();
    for ws in [
        ws,
        workspace_with_roster(
            home.path(),
            &state,
            culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap(),
        ),
    ] {
        assert_eq!(
            ws.lint_sql(&ws.connections().select("pilot").unwrap(), "SELECT 1").unwrap_err().hint.as_deref(),
            Some("mysql")
        );
        assert_eq!(state.factories.load(Ordering::Acquire), 0);
    }
}

#[test]
fn lint_refuses_a_replacement_after_selecting_the_summary() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    crate::reports::save(
        &ws.reports().directory("pilot").unwrap(),
        &crate::fixture_admission::analyze_fixture(snapshot),
    )
    .unwrap();
    let store = crate::store::Store::new(ws.paths());
    let mut replacement = store.get("pilot").unwrap();
    replacement.id = crate::store::new_connection_id().unwrap();
    crate::AFTER_LINT_SELECTION.set(Some(Box::new(move || {
        store.insert_or_replace("pilot", replacement, true).unwrap();
    })));
    assert_same_refusal(
        ws.lint_sql(&ws.connections().select("pilot").unwrap(), "SELECT 1").unwrap_err(),
        &culprit_protocol::SessionActionTarget::changed(),
        "lint",
    );
}

#[test]
fn a_missing_alias_cannot_select_another_rows_report_key() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    ws.store.update("pilot", |row| row.id = "orders".into()).unwrap();
    let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    crate::reports::save(
        &ws.reports().directory("pilot").unwrap(),
        &crate::fixture_admission::analyze_fixture(snapshot),
    )
    .unwrap();

    assert!(ws.reports().latest("pilot", Default::default()).unwrap().is_some());
    assert_same_refusal(
        ws.reports().latest("orders", Default::default()).err().unwrap(),
        &crate::store::connection_not_found("orders"),
        "report",
    );
}

#[test]
fn lint_reports_corrupt_snapshot_before_admitting_its_saved_engine() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let report = crate::fixture_admission::analyze_fixture(snapshot);
    let directory = ws.reports().directory("pilot").unwrap();
    crate::reports::save(&directory, &report).unwrap();
    let path = directory.join(format!("{}.json", report.snapshot.id));
    std::fs::write(&path, b"{").unwrap();
    let expected = crate::reports::decode_snapshot(&path).err().unwrap();
    let excluding = workspace_with_roster(
        home.path(),
        &state,
        culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap(),
    );
    for workspace in [ws, excluding] {
        assert_same_refusal(
            workspace.lint_sql(&workspace.connections().select("pilot").unwrap(), "SELECT 1").err().unwrap(),
            &expected,
            "lint",
        );
        assert!(workspace.lint_cache.lock().unwrap().is_none());
    }
}

#[test]
fn local_mark_cycle_works_when_agent_access_is_off() {
    let home = tempfile::tempdir().unwrap();
    let ws = configured(home.path(), &Arc::new(State::default()));
    let former = ws.agent_read("pilot").unwrap();
    ws.set_agent_access("pilot", crate::AgentAccess::Off).unwrap();
    let mark = ws.timeline().mark(&ws.connections().select("pilot").unwrap(), "fixture note", None, "owner").unwrap();
    assert_eq!(ws.timeline().marks("pilot").unwrap().iter().map(|mark| &mark.id).collect::<Vec<_>>(), [&mark.id]);
    assert!(former.mark("an agent note", None, "agent").is_err());
    assert_eq!(ws.timeline().unmark(&ws.connections().select("pilot").unwrap(), &mark.id).unwrap().id, mark.id);
    assert!(ws.timeline().marks("pilot").unwrap().is_empty());
}

#[tokio::test]
async fn immediate_consent_withholds_a_dispatched_write_after_route_loss() {
    for saved in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let state = Arc::new(State::default());
        let ws = configured(home.path(), &state);
        ws.connections().set_environment("pilot", culprit_model::Environment::Production).unwrap();
        state.pause_write.store(true, Ordering::Release);
        let sql = "UPDATE orders SET status = 1";
        if saved {
            ws.queries()
                .put(crate::saved::SaveQuery {
                    name: "fixture".into(),
                    sql: sql.into(),
                    connection: Some("pilot".into()),
                    description: None,
                    previous_name: None,
                })
                .unwrap();
        }
        let mut run = Box::pin(tokio::time::timeout(std::time::Duration::from_secs(60), async {
            if saved {
                ws.execution().run_saved("fixture", None, 100, true).await
            } else {
                ws.execution().run("pilot", sql, 100, true).await
            }
        }));
        tokio::select! {
            _ = state.write_entered.notified() => {}
            _ = &mut run => panic!("the production write did not reach the provider"),
        }
        ws.connections().remove("pilot").unwrap().report_retirement.unwrap();
        state.write_release.notify_one();
        let error = run.await.unwrap().unwrap_err();
        assert_same_refusal(error, &crate::execution::approval::result_withheld(), "local production write");
        assert_eq!(state.writes.load(Ordering::SeqCst), 1);
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
        if saved {
            assert!(ws.queries().get("fixture").unwrap().last_run_at.is_none());
        }
    }
}

#[tokio::test]
async fn failing_to_issue_the_next_approval_reports_the_completed_statement() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    ws.connections().set_environment("pilot", culprit_model::Environment::Production).unwrap();
    let sql = "UPDATE orders SET status = 1";
    let statements = [sql.to_string(), "DELETE FROM orders".into()];
    let token =
        ws.execution().prepare_run_approval(&ws.connections().select("pilot").unwrap(), &statements).unwrap().unwrap();
    state.pause_write.store(true, Ordering::Release);
    state.write_release.notify_one();
    crate::execution::approval::FAIL_NEXT_APPROVAL.set(true);
    let error = ws
        .execution()
        .run_editor_statement(&ws.connections().select("pilot").unwrap(), sql, 100, Some(&token))
        .await
        .unwrap_err();
    assert_eq!(
        error.message,
        "The statement completed, but approval for the remaining statements could not be issued, so check the database before running the batch again."
    );
    assert_ne!(error.message, crate::execution::approval::refused().message);
    assert!(
        ws.execution()
            .run_editor_statement(&ws.connections().select("pilot").unwrap(), &statements[1], 100, Some(&token))
            .await
            .is_err()
    );
    assert_eq!(state.writes.load(Ordering::SeqCst), 1);
}

#[test]
fn report_structure_is_identical_before_roster_admission() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let full = configured(home.path(), &state);
    let narrow = workspace_with_roster(
        home.path(),
        &state,
        culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap(),
    );
    let fixture: culprit_core::Report =
        serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
    let mut invalid_identity = fixture.clone();
    let snapshot = match &mut invalid_identity.evidence {
        Some(evidence) => &mut evidence.input,
        None => &mut invalid_identity.snapshot,
    };
    let mut identity = snapshot.database_identity();
    identity.database = "other".into();
    snapshot.identity = Some(identity);
    let mut mixed = fixture.clone();
    let input = Box::new(mixed.snapshot.clone());
    let mut collected = input.clone();
    collected.taken_at = "2026-03-01T10:00:00Z".into();
    mixed.evidence =
        Some(culprit_core::ReportEvidence { input, collected: Some(collected), recorded_changes: Vec::new() });
    for report in [&invalid_identity, &mixed] {
        crate::reports::save_for_connection(&full, "pilot", report).unwrap();
        for ws in [&full, &narrow] {
            let read = ws.agent_read("pilot").unwrap();
            let id = Some(report.snapshot.id.as_str());
            let expected = culprit_model::EngineRefusal::InvalidSource.into();
            crate::agent::REPORT_SELECTIONS.set(0);
            let error = read.report(None, id).unwrap_err();
            assert_same_refusal(error, &expected, "malformed saved report");
            let error = read
                .select_report_finding(None, id, "unused", culprit_model::error::Error::not_found("missing"))
                .unwrap_err();
            assert_same_refusal(error, &expected, "malformed saved report selection");
            assert_eq!(crate::agent::REPORT_SELECTIONS.get(), 0);
        }
    }
}

#[tokio::test]
async fn saved_route_debt_survives_rename_and_reopen_without_fencing_another_route() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    state.stop_snapshot.store(true, Ordering::SeqCst);
    *state.wait_engine.lock().unwrap() = Some(engine_ids::POSTGRES);
    let ws = Arc::new(configured(home.path(), &state));
    ws.connections()
        .add(NewConnection {
            name: "other".into(),
            input: "postgres://reader@other.example.test/shop".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let original = ws.store.get("pilot").unwrap();
    let scanning = ws.clone();
    let task = tokio::spawn(async move {
        crate::tests::observe_provider(&scanning, ProviderReadKind::Scan, async |operation| {
            scanning.scan("pilot", &SnapshotOptions::default(), operation).await
        })
        .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(60), state.entered.notified()).await.unwrap();

    let peer = workspace(home.path(), &state);
    let busy = peer.execution().wait_sample(&peer.connections().select("pilot").unwrap(), 1).await.unwrap_err();
    assert_eq!(busy.detail, Some(culprit_model::error::ErrorDetail::SourceAdmissionBusy));
    let busy_preview = peer
        .execution()
        .preview_table(
            &peer.connections().select("pilot").unwrap(),
            &culprit_model::sql::TablePreviewOptions {
                schema: "public".into(),
                table: "orders".into(),
                filter: None,
                order: None,
                limit: 1,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(busy_preview.detail, Some(culprit_model::error::ErrorDetail::SourceAdmissionBusy));
    assert_eq!(
        peer.execution().wait_sample(&peer.connections().select("other").unwrap(), 1).await.unwrap().engine,
        engine_ids::POSTGRES
    );
    let observation = ws.collection_admission_status().await.unwrap().observation_id.unwrap();
    assert!(peer.acknowledge_collection_quiescence(&observation).await.is_err());
    assert_eq!(state.factories.load(Ordering::SeqCst), 2);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());

    ws.connections().set_environment("pilot", culprit_model::Environment::Staging).unwrap();
    let edited = ws.execution().wait_sample(&ws.connections().select("pilot").unwrap(), 1).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&edited), CollectionStop::CancellationUnconfirmed);
    ws.connections().rename("pilot", "moved").unwrap();
    assert_eq!(ws.store.get("moved").unwrap().id, original.id);
    add_pilot(&ws);
    assert_ne!(ws.store.get("pilot").unwrap().id, original.id);
    drop(ws);
    drop(peer);
    let restarted = workspace(home.path(), &state);
    let fenced =
        restarted.execution().wait_sample(&restarted.connections().select("moved").unwrap(), 1).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&fenced), CollectionStop::CancellationUnconfirmed);
    assert_eq!(
        restarted.execution().wait_sample(&restarted.connections().select("pilot").unwrap(), 1).await.unwrap().engine,
        engine_ids::POSTGRES
    );
    let pending = restarted.collection_admission_status().await.unwrap();
    assert_eq!(pending.observation_id.as_deref(), Some(observation.as_str()));
    assert_eq!(pending.route.as_ref().and_then(SourceAdmissionRoute::saved_connection), Some("pilot"));
    restarted.acknowledge_collection_quiescence(&observation).await.unwrap();
    assert_eq!(
        restarted.execution().wait_sample(&restarted.connections().select("moved").unwrap(), 1).await.unwrap().engine,
        engine_ids::POSTGRES
    );
    assert!(!restarted.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn scan_recovery_selects_its_own_debt_and_refuses_retry_after_alias_reuse() {
    use culprit_core::ObservedScanAttempt;

    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    ws.connections()
        .add(NewConnection {
            name: "orders".into(),
            input: "postgres://reader@fixture.invalid/orders".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let connections = ws.connections();
    let first = connections.saved_route("pilot").unwrap();
    let second = connections.saved_route("orders").unwrap();
    let first_target = scan_recovery_route(&first);
    let second_target = scan_recovery_route(&second);
    let operation = connections.source_operation_on(&first, ProviderOperationObservation::unobserved()).await.unwrap();
    drop(operation);
    let owning_second =
        connections.source_operation_on(&second, ProviderOperationObservation::unobserved()).await.unwrap();
    let first_record = ws.scan_recovery_status(&first_target).await.unwrap().record;
    let second_record = ws.scan_recovery_status(&second_target).await.unwrap().record;
    let first_id = first_record.status.observation_id.unwrap();
    let second_id = second_record.status.observation_id.unwrap();
    let first_start = first_record.original_target.unwrap();
    let second_start = second_record.original_target.unwrap();
    assert_ne!(first_id, second_id);
    let busy = ws.acknowledge_scan_quiescence(&second_start, &second_id).await.unwrap_err();
    assert_eq!(busy.detail, Some(culprit_model::error::ErrorDetail::SourceAdmissionBusy));
    drop(owning_second);

    let displayed_scope = second.stored.preference_scope();
    let options = SnapshotOptions::default();
    async fn observed_for_target(
        ws: &Workspace,
        name: &str,
        scope: &str,
        options: &SnapshotOptions,
        retry: Option<&crate::ScanRecoveryRoute>,
    ) -> culprit_model::Result<(ObservedScanAttempt, Option<crate::ScanRecoveryRoute>)> {
        let connections = ws.connections();
        let selected = match connections.displayed_target(name, scope) {
            Ok(selected) => selected,
            Err(error) => return Ok((ws.failed_scan_attempt(error)?, retry.cloned())),
        };
        ws.observed_scan_for(&selected, options, retry).await
    }
    let (attempt, target) = observed_for_target(&ws, "orders", &displayed_scope, &options, None).await.unwrap();
    let error = match attempt {
        ObservedScanAttempt::Failed { error, .. } | ObservedScanAttempt::NativeWorkUnconfirmed { error, .. } => error,
        _ => panic!("a fenced route cannot start a scan"),
    };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    let target = target.unwrap();
    assert_eq!(target, second_target);
    let status = ws.scan_recovery_status(&target).await.unwrap();
    assert!(status.can_retry);
    assert_eq!(status.record.status.observation_id.as_deref(), Some(second_id.as_str()));
    assert_eq!(ws.collection_admission_summary().await.unwrap().len(), 2);
    assert!(ws.acknowledge_scan_quiescence(&second_start, &first_id).await.is_err());

    ws.connections().rename("orders", "moved").unwrap();
    ws.connections()
        .add(NewConnection {
            name: "orders".into(),
            input: "postgres://reader@fixture.invalid/other".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    drop(ws);
    let ws = workspace(home.path(), &state);
    let status = ws.scan_recovery_status(&target).await.unwrap();
    assert_eq!(status.current_target, CurrentRecoveryTarget::Known { name: "moved".into(), matches_original: false });
    assert!(!status.can_retry);
    assert_eq!(status.record.status.route.as_ref().and_then(SourceAdmissionRoute::saved_connection), Some("orders"));
    assert_eq!(status.record.status.observation_id.as_deref(), Some(second_id.as_str()));
    let replacement = scan_recovery_route(&ws.connections().saved_route("orders").unwrap());
    assert!(ws.scan_recovery_status(&replacement).await.unwrap().can_retry);
    assert!(ws.scan_recovery_status(&replacement).await.unwrap().record.status.observation_id.is_none());
    ws.acknowledge_scan_quiescence(&second_start, &second_id).await.unwrap();
    let pending = ws.collection_admission_summary().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].status.observation_id.as_deref(), Some(first_id.as_str()));
    for (name, scope) in [
        ("orders", ws.connections().get("orders").unwrap().preference_scope),
        ("moved", ws.connections().get("moved").unwrap().preference_scope),
        ("missing", displayed_scope),
    ] {
        let options = SnapshotOptions::default();
        let (attempt, retry) = match ws.connections().displayed_target(name, &scope) {
            Ok(selected) => ws.observed_scan_for(&selected, &options, Some(&target)).await.unwrap(),
            Err(error) => (ws.failed_scan_attempt(error).unwrap(), Some(target.clone())),
        };
        let ObservedScanAttempt::Failed { error, .. } = attempt else {
            panic!("a stale recovery action must refuse before provider setup");
        };
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(retry.as_ref(), Some(&target));
    }
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    *state.wait_engine.lock().unwrap() = Some(engine_ids::POSTGRES);
    assert_eq!(
        ws.execution().wait_sample(&ws.connections().select("orders").unwrap(), 1).await.unwrap().engine,
        engine_ids::POSTGRES
    );
    assert_eq!(ws.collection_admission_summary().await.unwrap().len(), 1);
    ws.acknowledge_scan_quiescence(&first_start, &first_id).await.unwrap();
    assert!(ws.collection_admission_summary().await.unwrap().is_empty());
}

#[tokio::test]
async fn retargeted_scan_keeps_the_original_start_and_requires_a_fresh_action() {
    use culprit_core::ObservedScanAttempt;

    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    ws.store
        .update("pilot", |row| {
            row.host = "original.fixture.invalid".into();
            row.port = Some(5432);
            row.user = Some("fixture-private-login".into());
            row.password_env = Some("FIXTURE_PRIVATE_PASSWORD".into());
            row.options.insert("region".into(), "fixture-private-option".into());
        })
        .unwrap();
    let first = ws.connections().saved_route("pilot").unwrap();
    let first_binding = scan_recovery_route(&first);
    let connections = ws.connections();
    let mut op = connections.source_operation_on(&first, ProviderOperationObservation::unobserved()).await.unwrap();
    op.native_started();
    drop(op);
    let inspected = ws.scan_recovery_status(&first_binding).await.unwrap();
    assert!(inspected.can_retry);
    let original_bytes = std::fs::read(ws.route_admission_path("pilot").join("state.json")).unwrap();
    let journal = String::from_utf8_lossy(&original_bytes);
    for private in
        ["fixture-private-login", "FIXTURE_PRIVATE_PASSWORD", "fixture-private-option", "postgres://", "auth"]
    {
        assert!(!journal.contains(private), "the journal contained {private}");
    }

    ws.store
        .update("pilot", |row| {
            row.host = "replacement.fixture.invalid".into();
            row.port = Some(5433);
        })
        .unwrap();
    drop(ws);
    let ws = workspace(home.path(), &state);
    let options = SnapshotOptions::default();
    let scope = ws.connections().get("pilot").unwrap().preference_scope;
    let connections = ws.connections();
    let pilot = connections.displayed_target("pilot", &scope).unwrap();
    let (fenced, target) = ws.observed_scan_for(&pilot, &options, None).await.unwrap();
    let error = match fenced {
        ObservedScanAttempt::Failed { error, .. } | ObservedScanAttempt::NativeWorkUnconfirmed { error, .. } => error,
        _ => panic!("a retargeted route with outstanding work must stay fenced"),
    };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    let latest = target.unwrap();
    assert_eq!(latest.connection_id, first_binding.connection_id);
    assert_eq!(latest.name, first_binding.name);
    assert_ne!(latest.revision, first_binding.revision);
    let status = ws.scan_recovery_status(&latest).await.unwrap();
    assert_eq!(status.current_target, CurrentRecoveryTarget::Known { name: "pilot".into(), matches_original: false });
    assert!(!status.can_retry);
    let original = status.record.original_target.unwrap();
    assert_eq!(original.route, first_binding);
    assert_eq!(original.host, RecoveryLabel::from_configured("original.fixture.invalid"));
    assert_eq!(original.port, Some(5432));
    assert_eq!(original.database, RecoveryLabel::from_configured("demo"));
    let id = status.record.status.observation_id.unwrap();
    assert_eq!(inspected.record.status.observation_id.as_deref(), Some(id.as_str()));
    let mut replacement = original.clone();
    replacement.route = latest.clone();
    replacement.host = RecoveryLabel::from_configured("replacement.fixture.invalid");
    replacement.port = Some(5433);
    assert!(ws.acknowledge_scan_quiescence(&replacement, &id).await.is_err());
    assert_eq!(std::fs::read(ws.route_admission_path("pilot").join("state.json")).unwrap(), original_bytes);
    ws.acknowledge_scan_quiescence(&original, &id).await.unwrap();
    let verified = ws.scan_recovery_status(&first_binding).await.unwrap();
    assert!(!verified.record.status.source_quiescence_required);
    assert!(!verified.can_retry);

    let (stale, retry) = ws.observed_scan_for(&pilot, &options, Some(&first_binding)).await.unwrap();
    let ObservedScanAttempt::Failed { error, .. } = stale else {
        panic!("an outdated retry must fail before provider setup");
    };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(retry.as_ref(), Some(&first_binding));
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);

    let (fresh, captured) = ws.observed_scan_for(&pilot, &options, None).await.unwrap();
    assert!(matches!(fresh, ObservedScanAttempt::Complete { .. }), "{fresh:?}");
    assert_eq!(captured.as_ref(), Some(&latest));
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    assert!(ws.collection_admission_summary().await.unwrap().is_empty());
}

#[tokio::test]
async fn file_route_recovery_records_the_database_without_inventing_a_host() {
    let home = tempfile::tempdir().unwrap();
    let ws = configured(home.path(), &Arc::new(State::default()));
    ws.connections()
        .add(NewConnection {
            name: "local".into(),
            input: "sqlite:orders.db".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let connections = ws.connections();
    let route = connections.saved_route("local").unwrap();
    let operation = connections.source_operation_on(&route, ProviderOperationObservation::unobserved()).await.unwrap();
    drop(operation);
    let status = ws.scan_recovery_status(&scan_recovery_route(&route)).await.unwrap();
    assert!(status.can_retry);
    let target = status.record.original_target.unwrap();
    assert_eq!(target.engine, engine_ids::SQLITE);
    assert!(target.host.is_none());
    assert!(target.port.is_none());
    assert!(matches!(target.database, Some(RecoveryLabel::Named { label }) if label.ends_with("orders.db")));
}

#[tokio::test]
async fn opaque_database_names_reach_the_provider_and_stay_masked_on_reopen() {
    let home = tempfile::tempdir().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = seen.clone();
    let ws = provisioned_workspace(home.path(), culprit_portable_roster::builtin_roster())
        .with_provider(
            engine_ids::POSTGRES,
            crate::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(move |spec, _| {
                    captured.lock().unwrap().push(spec.database.clone());
                    Err(CollectionStop::CancellationUnconfirmed.error())
                }),
                crate::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    let databases = ["lab://archive", "postgres://reader:fixture-private@other.invalid/orders?sslmode=verify-full"];
    for (name, database) in ["opaque", "masked"].into_iter().zip(databases) {
        ws.connections()
            .add(NewConnection {
                name: name.into(),
                input: "postgres://reader@fixture.invalid:5432".into(),
                database: Some(database.into()),
                auth: Some(AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        let (_, probe) = ws.observed_connection_probe(name).await.unwrap();
        assert!(matches!(
            probe.outcome,
            culprit_model::reports::provider_acquisition::ProbeOutcome::NativeWorkUnconfirmed { .. }
        ));
        let bytes = std::fs::read_to_string(ws.route_admission_path(name).join("state.json")).unwrap();
        assert!(!bytes.contains(database));
        assert!(!bytes.contains("fixture-private"));
    }
    assert_eq!(*seen.lock().unwrap(), databases.map(|database| Some(database.to_owned())));
    drop(ws);
    let restarted = workspace(home.path(), &Arc::new(State::default()));
    let records = restarted.collection_admission_summary().await.unwrap();
    assert_eq!(records.len(), 2);
    for record in records {
        let original = record.original_target.unwrap();
        assert_eq!(original.database, Some(RecoveryLabel::Masked));
        assert_eq!(original.host, RecoveryLabel::from_configured("fixture.invalid"));
        restarted.acknowledge_scan_quiescence(&original, &record.status.observation_id.unwrap()).await.unwrap();
    }
    assert!(restarted.collection_admission_summary().await.unwrap().is_empty());
}

#[tokio::test]
async fn recovery_keeps_the_journal_visible_and_owned_when_current_declarations_fail() {
    for unreadable in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let state = Arc::new(State::default());
        let ws = configured(home.path(), &state);
        let connections = ws.connections();
        let route = connections.saved_route("pilot").unwrap();
        let binding = scan_recovery_route(&route);
        let owner = connections.source_operation_on(&route, ProviderOperationObservation::unobserved()).await.unwrap();
        let valid = ws.scan_recovery_status(&binding).await.unwrap();
        assert_eq!(valid.current_target, CurrentRecoveryTarget::Known { name: "pilot".into(), matches_original: true });
        let original = valid.record.original_target.unwrap();
        let id = valid.record.status.observation_id.unwrap();

        let store = ws.paths().connections_file();
        let prior = std::fs::read(&store).unwrap();
        if unreadable {
            std::fs::remove_file(&store).unwrap();
            std::fs::create_dir(&store).unwrap();
        } else {
            std::fs::write(&store, "[malformed declaration").unwrap();
        }
        let blocked = ws.scan_recovery_status(&binding).await.unwrap();
        assert_eq!(blocked.current_target, CurrentRecoveryTarget::Unknown);
        assert!(!blocked.can_retry);
        assert_eq!(blocked.record.original_target.as_ref(), Some(&original));
        assert_eq!(blocked.record.status.observation_id.as_deref(), Some(id.as_str()));
        assert_eq!(
            ws.acknowledge_scan_quiescence(&original, &id).await.unwrap_err().detail,
            Some(culprit_model::error::ErrorDetail::SourceAdmissionBusy)
        );
        drop(owner);
        drop(ws);

        let ws = workspace(home.path(), &state);
        let blocked = ws.scan_recovery_status(&binding).await.unwrap();
        assert_eq!(blocked.current_target, CurrentRecoveryTarget::Unknown);
        assert!(!blocked.can_retry);
        assert_eq!(blocked.record.original_target.as_ref(), Some(&original));
        let other_operator = workspace(home.path(), &state);
        let (first, second) = tokio::join!(
            ws.acknowledge_scan_quiescence(&original, &id),
            other_operator.acknowledge_scan_quiescence(&original, &id)
        );
        assert_ne!(first.is_ok(), second.is_ok(), "an intact journal permits exactly one acknowledgement");
        let quiet = ws.scan_recovery_status(&binding).await.unwrap();
        assert!(!quiet.record.status.source_quiescence_required);
        assert!(!quiet.can_retry);
        assert_eq!(quiet.current_target, CurrentRecoveryTarget::Unknown);
        assert_eq!(state.factories.load(Ordering::SeqCst), 0);

        if unreadable {
            std::fs::remove_dir(&store).unwrap();
        }
        std::fs::write(&store, prior).unwrap();
        assert!(ws.scan_recovery_status(&binding).await.unwrap().can_retry);
        let removed = ws.connections().remove("pilot").unwrap();
        assert!(removed.warning.is_none());
        removed.report_retirement.unwrap();
        let absent = ws.scan_recovery_status(&binding).await.unwrap();
        assert_eq!(absent.current_target, CurrentRecoveryTarget::Absent);
        assert!(!absent.can_retry);
    }
}

#[tokio::test]
async fn a_fenced_saved_route_cannot_run_scheduled_discovery_but_another_route_can() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    ws.connections()
        .add(NewConnection {
            name: "other".into(),
            input: "postgres://reader@other.example.test/shop".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let connections = ws.connections();
    let route = connections.saved_route("pilot").unwrap();
    let operation = connections.source_operation_on(&route, ProviderOperationObservation::unobserved()).await.unwrap();
    drop(operation);

    let admission = |name| discovery_admission(&ws, name);
    let blocked = ws
        .discover_intervals_admitted(
            &ws.connections().select("pilot").unwrap(),
            &discovery_request(),
            &admission("pilot"),
        )
        .await
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&blocked.error), CollectionStop::SourceUnavailable);
    assert_eq!(blocked.source_work, Some(culprit_protocol::SourceWorkState::NotStarted));
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    let other = ws
        .discover_intervals_admitted(
            &ws.connections().select("other").unwrap(),
            &discovery_request(),
            &admission("other"),
        )
        .await
        .unwrap();
    assert_eq!(other.intervals.len(), 1);
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn draft_probes_share_a_fence_without_blocking_a_saved_read() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    *state.wait_engine.lock().unwrap() = Some(engine_ids::POSTGRES);
    let ws = configured(home.path(), &state);
    let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let observation = owner.operation().unwrap();
    let invocation_id = observation.observation_id().unwrap();
    let operation = ws
        .connections()
        .begin_source_operation(&OperationRoute::Draft { invocation_id }, None, observation)
        .await
        .unwrap();
    drop(operation);
    let next = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let draft = NewConnection {
        name: "draft".into(),
        input: "postgres://reader@draft.example.test/shop".into(),
        auth: Some(AuthKind::NONE),
        ..Default::default()
    };
    let error =
        ws.connections().probe(crate::ProbeRequest::Draft(&draft), next.operation().unwrap()).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert_eq!(
        ws.execution().wait_sample(&ws.connections().select("pilot").unwrap(), 1).await.unwrap().engine,
        engine_ids::POSTGRES
    );
}

#[tokio::test]
async fn history_denial_carries_settlement_only_after_the_native_owner_confirms_closure() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State { discovery_denied: AtomicBool::new(true), ..Default::default() });
    let ws = configured(home.path(), &state);
    let admission = || discovery_admission(&ws, "pilot");
    let refused = ws
        .discover_intervals_admitted(&ws.connections().select("pilot").unwrap(), &discovery_request(), &admission())
        .await
        .unwrap_err();
    assert_eq!(refused.error.code, ErrorCode::PermissionDenied);
    assert_eq!(refused.source_work, Some(culprit_protocol::SourceWorkState::Quiescent));
    assert!(!ws.collection_admission_status().await.unwrap().source_quiescence_required);

    state.uncertain_after_discovery.store(true, Ordering::Release);
    let uncertain = ws
        .discover_intervals_admitted(&ws.connections().select("pilot").unwrap(), &discovery_request(), &admission())
        .await
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&uncertain.error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(uncertain.source_work, None);
    assert!(ws.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn a_peer_acknowledgement_cannot_reuse_a_cached_provider_with_uncertain_shutdown() {
    let home = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let ws = configured(home.path(), &state);
    let admission = || discovery_admission(&ws, "pilot");
    ws.discover_intervals_admitted(&ws.connections().select("pilot").unwrap(), &discovery_request(), &admission())
        .await
        .unwrap();
    state.uncertain_after_discovery.store(true, Ordering::SeqCst);
    let failure = ws
        .discover_intervals_admitted(&ws.connections().select("pilot").unwrap(), &discovery_request(), &admission())
        .await
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&failure.error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(failure.source_work, None);
    assert_eq!(state.factories.load(Ordering::SeqCst), 1, "quiet work reused its cached provider");
    let id = ws.collection_admission_status().await.unwrap().observation_id.unwrap();
    let peer = workspace(home.path(), &state);
    peer.acknowledge_collection_quiescence(&id).await.unwrap();
    state.uncertain.store(false, Ordering::SeqCst);
    ws.discover_intervals_admitted(&ws.connections().select("pilot").unwrap(), &discovery_request(), &admission())
        .await
        .unwrap();
    assert_eq!(state.factories.load(Ordering::SeqCst), 2, "uncertain work must retire its cached provider");
}
