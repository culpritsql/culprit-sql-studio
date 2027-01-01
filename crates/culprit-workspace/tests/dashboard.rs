//! Desktop polling uses the same live projection as the CLI, without reading another window's report.
use async_trait::async_trait;
use culprit_core::{ListedLocks, LiveState, Report, SnapshotDraft as Snapshot};
use culprit_model::reports::dashboard::{Dashboard, TileKey, TileStatus};
use culprit_model::{
    AuthKind, EngineId, ServerInfo,
    error::{Error, ErrorCode, Result},
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::engine_ids;
use culprit_workspace::{NewConnection, Provider, ProviderReads, Workspace};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

const REPLAY_HOST: &str = "replay.invalid";
const REPLAY_DATABASE: &str = "demo";

#[derive(Clone)]
struct Reader {
    reads: Arc<AtomicUsize>,
    response: Result<LiveState>,
    locks: Result<ListedLocks>,
    lists: Arc<AtomicUsize>,
}

#[async_trait]
impl culprit_workspace::ScanSource for Reader {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(engine_ids::POSTGRES)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Err(Error::invalid("a live refresh needs no extra probe"))
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        Err(Error::invalid("a live refresh must not scan"))
    }
}

#[async_trait]
impl ProviderReads for Reader {
    async fn lock_waits(&self) -> Result<ListedLocks> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        self.locks.clone()
    }
}

#[async_trait]
impl culprit_workspace::QuerySession for Reader {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Err(Error::invalid("not needed"))
    }
    async fn live(&self) -> Result<LiveState> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.response.clone()
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(Error::invalid("not needed"))
    }
}

impl Provider for Reader {}

fn recorded() -> LiveState {
    let mut all: std::collections::BTreeMap<String, LiveState> =
        serde_json::from_str(include_str!("../../../fixtures/live.sample.json")).unwrap();
    all.remove("postgres").unwrap()
}

// The browser demo shows this capture as recorded, so it must say what each engine's finished read says about the
// captured sessions.
#[test]
fn the_live_sample_says_what_a_finished_read_says() {
    let all: std::collections::BTreeMap<String, LiveState> =
        serde_json::from_str(include_str!("../../../fixtures/live.sample.json")).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    for (key, engine) in
        [("mssql", engine_ids::MSSQL), ("mysql", engine_ids::MYSQL), ("postgres", engine_ids::POSTGRES)]
    {
        let recorded = &all[key];
        let mut finished = recorded.clone();
        finished.finish_read(roster.require(&engine).unwrap().spec());
        assert!(!finished.finished.idle_in_transaction.is_empty(), "{key} has an idle transaction to show");
        assert_eq!(recorded.finished, finished.finished, "{key}");
    }
}

const CHOSEN_REPORT: &str = "20261110T080000Z";

fn dashboard() -> Dashboard {
    let report: Report = serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let admitted = culprit_workspace::resolve_report(&report, &roster).unwrap();
    let mut dashboard = culprit_workspace::dashboard_report_in(&admitted);
    dashboard.connection = "replayed".into();
    dashboard.report_id = CHOSEN_REPORT.into();
    dashboard.coverage = Some(culprit_model::i18n::ReportText::display_only("The selected report's coverage"));
    dashboard
}

struct Fixture {
    ws: Workspace,
    home: std::path::PathBuf,
    reads: Arc<AtomicUsize>,
    factories: Arc<AtomicUsize>,
    /// How often somebody asked for the list of locks.
    lists: Arc<AtomicUsize>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn fixture(tag: &str, response: Result<LiveState>) -> Fixture {
    fixture_in(tag, response, Ok(ListedLocks::without_cost(Vec::new())), culprit_portable_roster::builtin_roster())
}

fn fixture_in(
    tag: &str,
    response: Result<LiveState>,
    locks: Result<ListedLocks>,
    roster: culprit_model::Roster,
) -> Fixture {
    let home = std::env::temp_dir().join(format!("culprit-dashboard-{tag}-{}", std::process::id()));
    let reads = Arc::new(AtomicUsize::new(0));
    let factories = Arc::new(AtomicUsize::new(0));
    let lists = Arc::new(AtomicUsize::new(0));
    let reader = Reader { reads: reads.clone(), response, locks, lists: lists.clone() };
    let ws = Workspace::open_in(&home, Arc::new(roster))
        .with_provider(
            engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new({
                    let factories = factories.clone();
                    move |_, _context| {
                        factories.fetch_add(1, Ordering::SeqCst);
                        Ok(Box::new(reader.clone()))
                    }
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "replayed".into(),
            input: format!("postgres://reader@{REPLAY_HOST}/{REPLAY_DATABASE}").into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let mut report: Report = serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
    report.snapshot.id = CHOSEN_REPORT.into();
    report.snapshot.connection = "replayed".into();
    culprit_workspace::reports::save(&ws.reports().directory("replayed").unwrap(), &report).unwrap();
    Fixture { ws, home, reads, factories, lists }
}

#[tokio::test]
async fn a_dashboard_names_its_database_without_the_workspaces_key() {
    use culprit_model::disclosure::SqlDisclosure;

    let fixture = fixture("detached-live", Ok(recorded()));
    let connections = fixture.ws.connections();
    let replayed = connections.select("replayed").unwrap();
    let source = fixture.ws.local_saved_report_for(&replayed).unwrap();
    for live in [false, true] {
        let prepared = source.dashboard(None, live).await.unwrap();
        let policy = SqlDisclosure::redacted(prepared.engine());
        assert_eq!(prepared.present(policy).unwrap().database, "demo");
        assert_eq!(fixture.reads.load(Ordering::SeqCst), usize::from(live));
    }
}

fn actor(id: &str) -> culprit_model::ActivityKey {
    use culprit_model::{ActivityKey, NativeActivityIdentity};
    ActivityKey {
        session: NativeActivityIdentity { id: id.into(), generation: "fixture-generation".into() },
        request: Some(NativeActivityIdentity { id: "1".into(), generation: "fixture-request".into() }),
        transaction: None,
    }
}

fn nested_session(live: &mut LiveState) -> &mut culprit_protocol::Session {
    live.blocking.as_mut().unwrap().chains[0].tree.children[0].children[0].context.as_mut().unwrap()
}

fn with_nested_target(engine: EngineId) -> LiveState {
    let mut live = recorded();
    let session = nested_session(&mut live);
    session.action_target = Some(culprit_protocol::SessionActionTarget {
        context: culprit_protocol::NativeReadContext {
            target: culprit_model::identity::DatabaseIdentity::server(engine, REPLAY_DATABASE, REPLAY_HOST, 5432, None)
                .into(),
            partition: culprit_protocol::SourcePartition::InstanceLocal { member: None, epoch: None },
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            database_writable: None,
        },
        activity: actor(&session.id),
        statement: None,
    });
    let mut frame: culprit_core::telemetry::ActivityCensusRead =
        serde_json::from_str(include_str!("../../../fixtures/session-census.native.json")).unwrap();
    frame.source.target = culprit_model::identity::DatabaseIdentity::server(
        engine_ids::POSTGRES,
        REPLAY_DATABASE,
        REPLAY_HOST,
        5432,
        None,
    )
    .into();
    for row in &mut frame.observations {
        row.session_context = None;
    }
    assert!(frame.frame().is_ok());
    live.activity_census = Some(Box::new(frame));
    live
}

#[tokio::test]
async fn a_foreign_nested_blocking_target_refuses_the_live_slot_under_both_rosters() {
    for (tag, roster) in [
        ("full", culprit_portable_roster::builtin_roster()),
        ("narrow", culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap()),
    ] {
        let f = fixture_in(
            tag,
            Ok(with_nested_target(engine_ids::MSSQL)),
            Ok(ListedLocks::without_cost(Vec::new())),
            roster,
        );
        let (before, binding) =
            f.ws.execution()
                .select_dashboard_for(
                    &f.ws.connections().select("replayed").unwrap(),
                    culprit_workspace::ReportTarget::Exact(CHOSEN_REPORT),
                )
                .unwrap();
        let reply =
            f.ws.execution().dashboard_live("replayed", &before.report_id, binding.as_deref().unwrap()).await.unwrap();
        assert!(reply.live.is_none());
        let error = reply.error.unwrap();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
        for tile in before.tiles.iter().filter(|tile| tile.key != TileKey::Now) {
            assert_eq!(reply.dashboard.tile(tile.key), Some(tile));
        }
    }
}

#[tokio::test]
async fn a_view_keeps_its_sessions_and_who_blocks_whom_if_nobody_can_name_the_locks() {
    let late = "Culprit's question about the locks of these sessions ran out of time.";
    let refused = "Lock details were unavailable: Permission denied";
    for (tag, error, says) in [
        ("late-locks", culprit_protocol::CollectionStop::TimedOut.error(), late),
        ("refused-locks", Error::new(ErrorCode::PermissionDenied, "the server's own words"), refused),
    ] {
        let mut live = recorded();
        (live.blocking, live.notes) = (None, Vec::new());
        let sessions = live.sessions.len();
        let f = fixture_in(tag, Ok(live), Err(error), culprit_portable_roster::builtin_roster());
        let seen = f.ws.execution().live(&f.ws.connections().select("replayed").unwrap()).await.unwrap().into_live();
        assert_eq!(seen.sessions.len(), sessions);
        let blocking = seen.blocking.as_ref().unwrap();
        assert!(!blocking.chains.is_empty());
        assert_eq!(blocking.note.as_ref().unwrap().as_str(), says, "above the chains, not among the limitations");
        assert_eq!(seen.all_notes().count(), 1);
        assert!(!seen.finished.blocking_incomplete, "the sessions say who waits for whom");
    }
}

#[tokio::test]
async fn an_expensive_list_of_locks_stays_in_view_with_its_time_and_a_cheap_one_is_read_again() {
    for (tag, cpu_ms, lists) in [("expensive-locks", 400, 1), ("cheap-locks", 0, 2)] {
        let mut live = recorded();
        (live.blocking, live.notes) = (None, Vec::new());
        for session in live.sessions.iter_mut().filter(|session| session.blocked_by.is_some()) {
            session.wait_ms = Some(60_000.0);
        }
        let waiting = live.sessions.iter().find(|session| session.blocked_by.is_some()).unwrap();
        let object = Some("shop.orders".to_owned());
        let lock = culprit_core::LockWait { session: waiting.id.clone(), object, ..Default::default() };
        let cost = culprit_protocol::read_metrics::ReadCost { cpu_ms: Some(cpu_ms), ..Default::default() };
        let locks = Ok(ListedLocks { waits: vec![lock], cost });
        let f = fixture_in(tag, Ok(live), locks, culprit_portable_roster::builtin_roster());
        let connections = f.ws.connections();
        let connection = connections.select("replayed").unwrap();
        let first = f.ws.execution().live(&connection).await.unwrap().into_live();
        let second = f.ws.execution().live(&connection).await.unwrap().into_live();
        assert_eq!(f.lists.load(Ordering::SeqCst), lists, "{tag}");
        assert!(first.notes.is_empty() && first.blocking.is_some());
        let (now, before) = (second.blocking.as_ref().unwrap(), first.blocking.as_ref().unwrap());
        assert_eq!(now.chains, before.chains, "the same waits, with the same lock");
        assert_eq!(second.finished.blocking_incomplete, first.finished.blocking_incomplete, "nobody is missing");
        assert_eq!(second.all_notes().count(), 2 - lists);
        assert!(second.all_notes().all(|note| {
            note.as_str().contains("the list of locks is expensive for this server. Culprit reads the next one in ")
        }));
        let asked = f.ws.execution().live_now(&connection).await.unwrap().into_live();
        assert_eq!(f.lists.load(Ordering::SeqCst), lists + 1, "somebody asked for it");
        assert_eq!(asked.all_notes().count(), 0);
    }
}

#[tokio::test]
async fn a_foreign_native_lock_is_refused_before_fallback_blocking_analysis() {
    let mut live = recorded();
    live.blocking = None;
    let waiting = live.sessions.iter().find(|session| session.blocked_by.is_some()).unwrap();
    let lock = culprit_core::LockWait {
        session: waiting.id.clone(),
        native: Some(Box::new(
            culprit_mssql::activity::locks::MssqlActivityLock::BlockingSession(Box::new(
                culprit_mssql::activity::locks::MssqlBlockingSessionPoint {
                    observed_at: "2020-01-01T12:00:00Z".into(),
                    waiter: actor(&waiting.id),
                    owners: Vec::new(),
                },
            ))
            .into(),
        )),
        ..Default::default()
    };
    let locks = ListedLocks::without_cost(vec![lock]);
    let f = fixture_in("fallback-lock", Ok(live), Ok(locks), culprit_portable_roster::builtin_roster());
    let error = f.ws.execution().live(&f.ws.connections().select("replayed").unwrap()).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
}

#[tokio::test]
async fn a_production_blocking_subtree_preserves_context_and_clears_its_action_target() {
    let mut live = with_nested_target(engine_ids::POSTGRES);
    let f = fixture("production-blocking", Ok(live.clone()));
    f.ws.connections().set_environment("replayed", culprit_model::Environment::Production).unwrap();
    nested_session(&mut live).action_target = None;
    live.finish_read(crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).spec());
    assert!(live.blocking.as_ref().unwrap().chains.iter().all(|chain| chain.case.is_some()));
    let reply = f.ws.execution().live(&f.ws.connections().select("replayed").unwrap()).await.unwrap().into_live();
    assert_eq!(reply.blocking, live.blocking);
}

#[tokio::test]
async fn a_live_refresh_preserves_the_selected_report_and_ranks_its_new_session_tile() {
    let mut live = recorded();
    for session in live.sessions.iter_mut().filter(|s| s.blocked_by.is_some()) {
        session.wait_ms = Some(31_000.0);
    }
    live.blocking = culprit_core::blocking::analyze_in(
        crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).spec(),
        &live.sessions,
        &[],
        &[],
    );
    let f = fixture("success", Ok(live));
    let (before, binding) =
        f.ws.execution()
            .select_dashboard_for(
                &f.ws.connections().select("replayed").unwrap(),
                culprit_workspace::ReportTarget::Exact(CHOSEN_REPORT),
            )
            .unwrap();
    let result =
        f.ws.execution().dashboard_live("replayed", &before.report_id, binding.as_deref().unwrap()).await.unwrap();
    assert_eq!(f.reads.load(Ordering::SeqCst), 1);
    assert!(result.error.is_none());
    assert!(result.live.is_some());
    assert_eq!(result.dashboard.report_id, before.report_id);
    assert_eq!(result.dashboard.coverage, before.coverage);
    for tile in before.tiles.iter().filter(|t| t.key != TileKey::Now) {
        assert_eq!(result.dashboard.tile(tile.key), Some(tile));
    }
    assert_eq!(result.dashboard.attention.first(), Some(&TileKey::Now));
    assert_eq!(result.dashboard.tile(TileKey::Now).unwrap().status, TileStatus::Bad);
    assert_eq!(result.dashboard.headline, result.dashboard.tile(TileKey::Now).unwrap().takeaway);
}

#[tokio::test]
async fn a_failed_live_read_withholds_the_measurements_and_keeps_the_scan() {
    let f = fixture("error", Err(Error::new(ErrorCode::PermissionDenied, "Session visibility was denied")));
    let (before, binding) =
        f.ws.execution()
            .select_dashboard_for(
                &f.ws.connections().select("replayed").unwrap(),
                culprit_workspace::ReportTarget::Exact(CHOSEN_REPORT),
            )
            .unwrap();
    let result =
        f.ws.execution().dashboard_live("replayed", &before.report_id, binding.as_deref().unwrap()).await.unwrap();
    assert_eq!(f.reads.load(Ordering::SeqCst), 1);
    assert_eq!(result.error.unwrap().code, ErrorCode::PermissionDenied);
    assert!(result.live.is_none());
    let tile = result.dashboard.tile(TileKey::Now).unwrap();
    assert_eq!(tile.status, TileStatus::Unavailable);
    assert!(tile.metrics.is_empty());
    assert!(tile.takeaway.to_lowercase().contains("session visibility was denied"));
    assert_eq!(result.dashboard.report_id, before.report_id);
}

#[tokio::test]
async fn a_foreign_activity_frame_fails_the_live_slot_before_projection() {
    let mut live = recorded();
    let frame: culprit_core::telemetry::ActivityCensusRead =
        serde_json::from_str(include_str!("../../../fixtures/session-census.native.json")).unwrap();
    assert_eq!(frame.source.target.engine(), engine_ids::MSSQL);
    assert!(frame.frame().is_ok());
    live.activity_census = Some(Box::new(frame));
    let f = fixture("foreign-census", Ok(live));
    let (before, binding) =
        f.ws.execution()
            .select_dashboard_for(
                &f.ws.connections().select("replayed").unwrap(),
                culprit_workspace::ReportTarget::Exact(CHOSEN_REPORT),
            )
            .unwrap();
    let reply =
        f.ws.execution().dashboard_live("replayed", &before.report_id, binding.as_deref().unwrap()).await.unwrap();
    assert_eq!(f.reads.load(Ordering::SeqCst), 1);
    assert!(reply.live.is_none());
    let error = reply.error.unwrap();
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
    assert_eq!(reply.dashboard.report_id, before.report_id);
}

#[tokio::test]
async fn a_dashboard_binding_cannot_select_another_report() {
    let f = fixture("scope", Ok(recorded()));
    let (_, binding) =
        f.ws.execution()
            .select_dashboard_for(
                &f.ws.connections().select("replayed").unwrap(),
                culprit_workspace::ReportTarget::Exact(CHOSEN_REPORT),
            )
            .unwrap();
    assert!(
        f.ws.execution().dashboard_live("replayed", "20261110T080001Z", binding.as_deref().unwrap()).await.is_err()
    );
    assert_eq!(f.reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn other_dashboard_selections_do_not_evict_a_current_display() {
    let f = fixture("active-dashboard", Ok(recorded()));
    let connections = f.ws.connections();
    let replayed = connections.select("replayed").unwrap();
    let (shown, binding) =
        f.ws.execution()
            .select_dashboard_for(&replayed, culprit_workspace::ReportTarget::Exact(CHOSEN_REPORT))
            .unwrap();
    let binding = binding.unwrap();
    assert!(f.ws.execution().dashboard_live("replayed", &shown.report_id, &binding).await.unwrap().live.is_some());
    for _ in 0..32 {
        let (_, same) =
            f.ws.execution()
                .select_dashboard_for(&replayed, culprit_workspace::ReportTarget::Exact(CHOSEN_REPORT))
                .unwrap();
        assert_eq!(same.as_deref(), Some(binding.as_str()));
    }
    let mut report: Report = serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
    report.evidence = None;
    let directory = f.ws.reports().directory("replayed").unwrap();
    for index in 1..=32 {
        report.snapshot.id = format!("20261110T0800{index:02}Z");
        culprit_workspace::reports::save(&directory, &report).unwrap();
        f.ws.execution()
            .select_dashboard_for(&replayed, culprit_workspace::ReportTarget::Exact(&report.snapshot.id))
            .unwrap();
    }
    assert!(f.ws.execution().dashboard_live("replayed", &shown.report_id, &binding).await.unwrap().live.is_some());
    assert_eq!(f.reads.load(Ordering::Acquire), 2);
}

#[tokio::test]
async fn reassigned_alias_cannot_refresh_an_older_dashboard() {
    let f = fixture("reassigned-dashboard", Ok(recorded()));
    let (dashboard, binding) =
        f.ws.execution()
            .select_dashboard_for(
                &f.ws.connections().select("replayed").unwrap(),
                culprit_workspace::ReportTarget::Exact(CHOSEN_REPORT),
            )
            .unwrap();
    f.ws.connections().rename("replayed", "original").unwrap();
    f.ws.connections()
        .add(NewConnection {
            name: "replayed".into(),
            input: "postgres://reader@replacement.example.test/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let mut report: Report = serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
    report.snapshot.id = dashboard.report_id.clone();
    culprit_workspace::reports::save(&f.ws.reports().directory("replayed").unwrap(), &report).unwrap();
    let result = f.ws.execution().dashboard_live("replayed", &dashboard.report_id, binding.as_deref().unwrap()).await;
    assert_eq!(result.unwrap_err().message, culprit_model::t!("engine.execution.live_elsewhere"));
    assert_eq!(f.factories.load(Ordering::Acquire), 0);
    assert_eq!(f.reads.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn editing_the_saved_route_invalidates_its_dashboard_even_with_the_same_report_id() {
    let f = fixture("edited-dashboard", Ok(recorded()));
    let (selected, binding) =
        f.ws.execution()
            .select_dashboard_for(
                &f.ws.connections().select("replayed").unwrap(),
                culprit_workspace::ReportTarget::Exact(CHOSEN_REPORT),
            )
            .unwrap();
    let id = f.ws.connections().id("replayed").unwrap();
    f.ws.connections().set_environment("replayed", culprit_model::Environment::Production).unwrap();
    assert_eq!(f.ws.connections().id("replayed").unwrap(), id);
    let refusal =
        f.ws.execution()
            .dashboard_live("replayed", &selected.report_id, binding.as_deref().unwrap())
            .await
            .unwrap_err();
    assert_eq!(refusal.message, culprit_model::t!("engine.execution.live_elsewhere"));
    assert_eq!(f.factories.load(Ordering::Acquire), 0);
    assert_eq!(f.reads.load(Ordering::Acquire), 0);

    let (same_report, fresh) =
        f.ws.execution()
            .select_dashboard_for(
                &f.ws.connections().select("replayed").unwrap(),
                culprit_workspace::ReportTarget::Exact(CHOSEN_REPORT),
            )
            .unwrap();
    assert_eq!(selected.report_id, same_report.report_id);
    assert!(
        f.ws.execution()
            .dashboard_live("replayed", &same_report.report_id, fresh.as_deref().unwrap())
            .await
            .unwrap()
            .live
            .is_some()
    );
    assert_eq!(f.factories.load(Ordering::Acquire), 1);
    assert_eq!(f.reads.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn the_blocking_summary_and_dashboard_count_the_same_live_sessions() {
    let mut live = recorded();
    for (session, state) in live.sessions.iter_mut().zip(["idle in transaction", "idle", "active"]) {
        session.state = state.into();
        session.blocked_by = None;
    }
    live.blocking = None;
    let f = fixture("activity-count", Ok(live));
    let prepared = f.ws.execution().live(&f.ws.connections().select("replayed").unwrap()).await.unwrap();
    let tile = culprit_core::analysis::dashboard::now(prepared.engine().spec(), prepared.view());
    assert_eq!(prepared.active_session_count(), 1);
    assert_eq!(tile.metric("active").unwrap().value, Some(prepared.active_session_count() as f64));
}

#[test]
fn incomplete_lock_visibility_cannot_claim_zero_blocked_or_healthy_sessions() {
    let mut live = recorded();
    live.sessions.clear();
    live.blocking = None;
    live.notes = vec!["Lock instrumentation unavailable".into()];
    let result = culprit_core::analysis::dashboard::refresh(
        crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).spec(),
        dashboard(),
        Ok(live),
    );
    let now = result.dashboard.tile(TileKey::Now).unwrap();
    assert_eq!(now.status, TileStatus::Info);
    assert!(now.takeaway.contains("incomplete"));
    assert_eq!(now.metric("blocked").unwrap().value, None);
}

#[tokio::test]
async fn a_dashboard_is_pinned_to_the_displayed_report_when_another_window_finishes() {
    let f = fixture("selected-report", Err(Error::invalid("no live read needed")));
    f.ws.connections()
        .add(NewConnection {
            name: "windowed".into(),
            input: "mssql://reader@replay.invalid/culprit_demo".into(),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    let mut selected: Report = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
    selected.snapshot.connection = "windowed".into();
    selected.snapshot.id = "20261010T000000Z".into();
    let mut newer = selected.clone();
    newer.snapshot.id = "20261011T000000Z".into();
    newer.snapshot.options = Some(SnapshotOptions::default().with_window_minutes(60).unwrap());
    let w = newer.snapshot.workload.as_mut().unwrap();
    w.window_hours = Some(1.0);
    let end = culprit_model::format::epoch_seconds(w.window_end.as_deref().unwrap()).unwrap();
    w.window_start = Some(culprit_model::format::iso_from_epoch(end - 3600.0));
    let directory = f.ws.reports().directory("windowed").unwrap();
    culprit_workspace::reports::save(&directory, &selected).unwrap();
    culprit_workspace::reports::save(&directory, &newer).unwrap();
    let latest = f.ws.execution().dashboard("windowed", None, false).await.unwrap();
    let pinned =
        f.ws.execution()
            .select_dashboard_for(
                &f.ws.connections().select("windowed").unwrap(),
                culprit_workspace::ReportTarget::Exact(&selected.snapshot.id),
            )
            .map(|(dashboard, _)| dashboard)
            .unwrap();
    assert_eq!(latest.report_id, newer.snapshot.id);
    assert_eq!(pinned.report_id, selected.snapshot.id);
    assert_ne!(latest.coverage, pinned.coverage);
    assert_eq!(f.reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn renaming_a_connection_keeps_its_saved_dashboard_refreshable() {
    let f = fixture("renamed", Ok(recorded()));
    let mut report: Report = serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
    report.snapshot.connection = "replayed".into();
    culprit_workspace::reports::save(&f.ws.reports().directory("replayed").unwrap(), &report).unwrap();
    f.ws.connections().rename("replayed", "renamed").unwrap();
    let (pinned, binding) =
        f.ws.execution()
            .select_dashboard_for(
                &f.ws.connections().select("renamed").unwrap(),
                culprit_workspace::ReportTarget::Exact(&report.snapshot.id),
            )
            .unwrap();
    assert_eq!(pinned.connection, "renamed");
    assert_eq!(f.ws.execution().dashboard("renamed", None, false).await.unwrap().connection, "renamed");
    let refreshed =
        f.ws.execution().dashboard_live("renamed", &pinned.report_id, binding.as_deref().unwrap()).await.unwrap();
    assert!(refreshed.live.is_some());
    assert!(refreshed.error.is_none());
}

#[tokio::test]
async fn a_saved_report_has_the_name_and_environment_its_connection_has_today() {
    let f = fixture("renamed-report", Ok(recorded()));
    let mut report: Report = serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
    report.snapshot.connection = "replayed".into();
    report.snapshot.environment = culprit_model::Environment::Production;
    culprit_workspace::reports::save(&f.ws.reports().directory("replayed").unwrap(), &report).unwrap();
    f.ws.connections().rename("replayed", "renamed").unwrap();

    // A brief says which connection to scan again, so each of its readers has to know the new name.
    let id = &report.snapshot.id;
    let today = f.ws.connections().get("renamed").unwrap().environment;
    assert_ne!(today, report.snapshot.environment);
    let connections = f.ws.connections();
    let renamed = connections.select("renamed").unwrap();
    for read in [
        f.ws.local_saved_report_for(&renamed).unwrap().report().unwrap().unwrap(),
        f.ws.local_saved_report_for(&renamed).unwrap().select(|_| Ok(())).unwrap().unwrap().0,
        f.ws.reports().select_at("renamed", id, |_| Ok(())).unwrap().0,
        f.ws.reports().at("renamed", id).unwrap(),
        f.ws.reports().latest("renamed", Default::default()).unwrap().unwrap(),
        f.ws.agent_read("renamed").unwrap().report(None, None).unwrap().unwrap(),
    ] {
        assert_eq!((read.snapshot.connection.as_str(), read.snapshot.environment), ("renamed", today));
    }
}

#[test]
fn browser_live_views_are_the_shared_backend_assessment_for_each_recorded_state() {
    use serde_json::Value;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let samples: std::collections::BTreeMap<String, std::collections::BTreeMap<String, Value>> =
        serde_json::from_slice(&std::fs::read(root.join("dashboard-live.sample.json")).unwrap()).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    for (name, cases) in samples {
        let report = culprit_workspace::reading::open_in(&root.join(format!("{name}.report.json")), &roster).unwrap();
        let admitted = culprit_core::ResolvedReport::resolve(&report, &roster).unwrap();
        for (key, sample) in cases {
            let result = if key == "unavailable" {
                Err(Error::new(ErrorCode::PermissionDenied, "Session visibility was denied"))
            } else {
                Ok(serde_json::from_value::<LiveState>(sample["live"].clone()).unwrap())
            };
            let current = culprit_core::analysis::dashboard::refresh(
                admitted.snapshot().engine().spec(),
                culprit_workspace::dashboard_report_in(&admitted),
                result,
            );
            crate::invariants::assert_browser_json(
                &sample,
                &crate::invariants::browser_value(&admitted, &current),
                &format!("{name}/{key}: regenerate browser fixtures"),
            );
        }
    }
}

#[tokio::test]
async fn dashboard_refresh_keeps_the_exact_board_after_a_same_id_report_rewrite() {
    let f = fixture("rewritten-dashboard", Ok(recorded()));
    let connections = f.ws.connections();
    let replayed = connections.select("replayed").unwrap();
    let (original, binding) =
        f.ws.execution()
            .select_dashboard_for(&replayed, culprit_workspace::ReportTarget::Exact(CHOSEN_REPORT))
            .unwrap();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
    snapshot.id = CHOSEN_REPORT.into();
    snapshot.connection = "replayed".into();
    snapshot.workload = None;
    let report = crate::fixture_admission::analyze_fixture(snapshot);
    culprit_workspace::reports::save(&f.ws.reports().directory("replayed").unwrap(), &report).unwrap();
    let (replacement, _) =
        f.ws.execution()
            .select_dashboard_for(&replayed, culprit_workspace::ReportTarget::Exact(CHOSEN_REPORT))
            .unwrap();
    assert_ne!(replacement.coverage, original.coverage);
    let refresh =
        f.ws.execution().dashboard_live("replayed", CHOSEN_REPORT, binding.as_deref().unwrap()).await.unwrap();
    assert_eq!(refresh.dashboard.coverage, original.coverage);
    for tile in original.tiles.iter().filter(|tile| tile.key != TileKey::Now) {
        assert_eq!(refresh.dashboard.tile(tile.key), Some(tile));
    }
}
