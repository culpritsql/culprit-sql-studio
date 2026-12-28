//! The MCP scan publishes only the saved route granted at dispatch or its own committed query-log successor.

use super::*;
use culprit_core::{LiveState, SnapshotDraft as Snapshot};
use culprit_model::{
    AuthKind, ServerInfo,
    interactive::{ExplainMode, ResultSet},
};
use culprit_model::{
    error::{Error, ErrorCode, Result},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::{
    NewConnection, Provider, ProviderConstructionPolicy, ProviderReads, ProviderRegistration, Workspace,
};
use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::Notify;

const ALIAS: &str = "fixture-source";
const NATIVE_FAILURE: &str = "fixture read failed";
const FIXTURE_WATCHDOG: Duration = Duration::from_secs(60);

thread_local! {
    static AFTER_GRANT: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

pub(super) fn after_grant() {
    if let Some(edit) = AFTER_GRANT.take() {
        edit();
    }
}

#[derive(Default)]
struct ScanProbe {
    opened: AtomicUsize,
    reads: AtomicUsize,
    entered: Notify,
    release: Notify,
}

struct PausedScan {
    probe: Arc<ScanProbe>,
    snapshot: Arc<Snapshot>,
    fails: bool,
}

#[async_trait::async_trait]
impl culprit_workspace::ScanSource for PausedScan {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(culprit_portable_roster::engine_ids::SQLITE)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        self.probe.reads.fetch_add(1, Ordering::SeqCst);
        self.probe.entered.notify_one();
        self.probe.release.notified().await;
        if self.fails {
            return Err(Error::new(ErrorCode::QueryFailed, NATIVE_FAILURE));
        }
        culprit_core::SnapshotAcquisition::from_snapshot((*self.snapshot).clone())
    }
    async fn probe(&self) -> Result<ServerInfo> {
        unreachable!("scan does not probe")
    }
}

impl ProviderReads for PausedScan {}

#[async_trait::async_trait]
impl culprit_workspace::QuerySession for PausedScan {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        unreachable!("scan does not explain")
    }
    async fn live(&self) -> Result<LiveState> {
        unreachable!("scan does not read live state")
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        unreachable!("scan does not run queries")
    }
}

impl Provider for PausedScan {}

struct Fixture {
    dir: PathBuf,
    server: CulpritMcp,
    probe: Arc<ScanProbe>,
}

impl Fixture {
    fn new(fails: bool) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let run = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("culprit-mcp-scan-route-{}-{run}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let database = dir.join("fixture.sqlite3");
        std::fs::write(&database, []).unwrap();
        let report: Report =
            serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap();
        let snapshot = Arc::new(report.snapshot);
        let probe = Arc::new(ScanProbe::default());
        let factory_probe = probe.clone();
        let workspace = Workspace::create_in(
            dir.join("workspace"),
            Arc::new(culprit_portable_roster::builtin_roster()),
            Arc::new(culprit_workspace::secrets::Memory::default()),
        )
        .unwrap()
        .with_provider(
            culprit_portable_roster::engine_ids::SQLITE,
            ProviderRegistration::new(
                culprit_portable_roster::engine_ids::SQLITE,
                Arc::new(move |_, _| {
                    factory_probe.opened.fetch_add(1, Ordering::SeqCst);
                    Ok(Box::new(PausedScan { probe: factory_probe.clone(), snapshot: snapshot.clone(), fails }))
                }),
                ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
        for name in [ALIAS, "replacement"] {
            workspace
                .connections()
                .add(NewConnection {
                    name: name.into(),
                    input: database.to_string_lossy().into_owned().into(),
                    auth: Some(AuthKind::NONE),
                    engine: Some(culprit_portable_roster::engine_ids::SQLITE),
                    ..Default::default()
                })
                .unwrap();
            assert!(workspace.connections().get(name).unwrap().query_log.is_none());
        }
        std::fs::write(database.with_extension("jsonl"), br#"{"sql":"SELECT 1","ms":1}"#).unwrap();
        let server = CulpritMcp::new(Arc::new(workspace), crate::Options::default());
        Self { dir, server, probe }
    }

    async fn scan(&self) -> rmcp::model::CallToolResult {
        self.call("scan").await
    }

    async fn call(&self, tool: &str) -> rmcp::model::CallToolResult {
        self.server.handle("fixture", tool, json!({"connection":ALIAS}).as_object().unwrap().clone()).await
    }

    fn seed_baseline(&self) -> String {
        let report: Report =
            serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap();
        culprit_workspace::reports::save_for_connection(&self.server.ws, ALIAS, &report).unwrap();
        report.snapshot.id
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Clone, Copy, Debug)]
enum Change {
    Replace,
    Revoke,
}

impl Change {
    fn apply(self, workspace: &Workspace) {
        match self {
            Self::Replace => {
                workspace.connections().rename(ALIAS, "original-source").unwrap();
                workspace.connections().rename("replacement", ALIAS).unwrap();
            }
            Self::Revoke => {
                workspace.set_agent_access(ALIAS, AgentAccess::Off).unwrap();
            }
        }
    }
}

#[tokio::test]
async fn scan_publishes_success_and_native_failure_with_its_own_query_log_link() {
    for fails in [false, true] {
        let fixture = Fixture::new(fails);
        let mut scan = Box::pin(tokio::time::timeout(FIXTURE_WATCHDOG, fixture.scan()));
        tokio::select! {
            _ = fixture.probe.entered.notified() => {}
            reply = &mut scan => panic!("the provider was not reached: {reply:?}"),
        }
        assert!(fixture.server.ws.connections().get(ALIAS).unwrap().query_log.is_some());
        fixture.probe.release.notify_one();
        let reply = scan.await.expect("scan did not settle");
        assert_eq!(reply.is_error == Some(true), fails, "{reply:?}");
        let body = reply.content[0].as_text().unwrap().text.as_str();
        assert_eq!(body.contains(NATIVE_FAILURE), fails, "{body}");
    }
}

#[tokio::test]
async fn scan_hides_a_replaced_or_revoked_grant_before_and_during_the_read() {
    let hidden = Fixture::new(false);
    Change::Revoke.apply(&hidden.server.ws);
    let hidden = serde_json::to_value(hidden.scan().await).unwrap();
    for change in [Change::Replace, Change::Revoke] {
        for fails in [false, true] {
            for before_read in [true, false] {
                let fixture = Fixture::new(fails);
                if before_read {
                    let workspace = fixture.server.ws.clone();
                    AFTER_GRANT.replace(Some(Box::new(move || change.apply(&workspace))));
                }
                let mut scan = Box::pin(tokio::time::timeout(FIXTURE_WATCHDOG, fixture.scan()));
                let reply = tokio::select! {
                    _ = fixture.probe.entered.notified() => {
                        assert!(!before_read, "native work started after {change:?}");
                        assert!(fixture.server.ws.connections().get(ALIAS).unwrap().query_log.is_some());
                        change.apply(&fixture.server.ws);
                        fixture.probe.release.notify_one();
                        scan.await
                    }
                    reply = &mut scan => {
                        assert!(before_read, "the provider was not reached: {reply:?}");
                        reply
                    }
                };
                let reply = reply.expect("scan did not settle");
                assert_eq!(serde_json::to_value(&reply).unwrap(), hidden, "{change:?}");
                let body = &reply.content[0].as_text().unwrap().text;
                let body: Value = serde_json::from_str(body).unwrap();
                assert_eq!(reply.is_error, Some(true), "{change:?}: {body}");
                assert_eq!(body["error"]["code"], "not_found");
                assert_eq!(body["error"]["message"], format!("No connection named '{ALIAS}'"));
                assert!(!body.to_string().contains(NATIVE_FAILURE));
                let expected_reads = usize::from(!before_read);
                assert_eq!(fixture.probe.opened.load(Ordering::SeqCst), expected_reads);
                assert_eq!(fixture.probe.reads.load(Ordering::SeqCst), expected_reads);
            }
        }
    }
}

#[tokio::test]
async fn verify_publishes_only_the_exact_successor_that_linked_its_query_log() {
    let hidden = Fixture::new(false);
    Change::Revoke.apply(&hidden.server.ws);
    let hidden_reply = serde_json::to_value(hidden.call("verify").await).unwrap();
    for fails in [false, true] {
        for edit in [false, true] {
            let fixture = Fixture::new(fails);
            let baseline = fixture.seed_baseline();
            let mut verify = Box::pin(tokio::time::timeout(FIXTURE_WATCHDOG, fixture.call("verify")));
            tokio::select! {
                _ = fixture.probe.entered.notified() => {}
                reply = &mut verify => panic!("the rescan did not reach the provider: {reply:?}"),
            }
            assert!(fixture.server.ws.connections().get(ALIAS).unwrap().query_log.is_some());
            if edit {
                fixture.server.ws.connections().set_environment(ALIAS, culprit_model::Environment::Production).unwrap();
            }
            fixture.probe.release.notify_one();
            let reply = verify.await.expect("verify did not settle");
            assert_eq!(fixture.probe.opened.load(Ordering::SeqCst), 1);
            assert_eq!(fixture.probe.reads.load(Ordering::SeqCst), 1);
            if edit {
                assert_eq!(serde_json::to_value(reply).unwrap(), hidden_reply);
            } else {
                assert_eq!(reply.is_error == Some(true), fails, "{reply:?}");
                let body = &reply.content[0].as_text().unwrap().text;
                if fails {
                    assert!(body.contains(NATIVE_FAILURE), "{body}");
                } else {
                    let body: Value = serde_json::from_str(body).unwrap();
                    assert_eq!(body["before_report_id"], baseline);
                    assert!(body["after_report_id"].is_string(), "{body}");
                }
            }
        }
    }
}

#[tokio::test]
async fn scan_and_verify_publish_setup_errors_after_linking_their_log() {
    use culprit_admission::{
        RecoveryLabel, RecoveryTransport, SavedAdmissionTarget, SourceAdmission, SourceAdmissionScope,
        SourceAdmissionStart, observation_identity,
    };
    use culprit_model::error_detail::CollectionStop;

    for tool in ["scan", "verify"] {
        let fixture = Fixture::new(false);
        fixture.seed_baseline();
        let before = fixture.server.ws.reports().history(ALIAS).unwrap().reports.len();
        let stored = culprit_workspace::store::Store::new(fixture.server.ws.paths()).get(ALIAS).unwrap();
        let journal = SourceAdmission::acquire(
            fixture.server.ws.paths().data.join("source-admission"),
            SourceAdmissionScope::saved(&stored.id),
        )
        .await
        .unwrap();
        journal
            .started(
                observation_identity().unwrap().observation_id,
                SourceAdmissionStart::Saved {
                    target: SavedAdmissionTarget {
                        route: fixture.server.ws.current_scan_recovery_route(&stored.id).unwrap().unwrap(),
                        engine: stored.engine,
                        host: RecoveryLabel::from_configured(&stored.host),
                        port: stored.port,
                        database: stored.database.as_deref().and_then(RecoveryLabel::from_configured),
                        transport: RecoveryTransport::Direct { draft: false },
                    },
                    test: None,
                },
            )
            .await
            .unwrap();
        drop(journal);

        let reply = tokio::time::timeout(FIXTURE_WATCHDOG, fixture.call(tool)).await.unwrap();
        assert_eq!(reply.is_error, Some(true));
        let body: Value = serde_json::from_str(&reply.content[0].as_text().unwrap().text).unwrap();
        assert_eq!(body["error"]["message"], CollectionStop::CancellationUnconfirmed.error().message, "{tool}: {body}");
        assert!(fixture.server.ws.connections().get(ALIAS).unwrap().query_log.is_some());
        assert_eq!(fixture.server.ws.reports().history(ALIAS).unwrap().reports.len(), before);
        assert_eq!(fixture.probe.opened.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.probe.reads.load(Ordering::SeqCst), 0);
    }
}
