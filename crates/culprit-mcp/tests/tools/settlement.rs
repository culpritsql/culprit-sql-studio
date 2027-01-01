//! Exercise cancellation on both sides of durable report writes and approved reads through the public MCP entry point.

use super::*;
use culprit_model::error::{Error, ErrorCode};
use culprit_model::{
    AuthKind, ServerInfo,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use tokio::sync::Notify;

struct PausedAnalysis {
    original: String,
    entered: Arc<Notify>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl culprit_core::Check for PausedAnalysis {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, _engines: culprit_model::CheckEngines<'_>) -> culprit_model::finding::CheckInfo {
        culprit_model::finding::CheckInfo {
            id: culprit_model::CheckId::parse("test.report-settlement").expect("declared check ID"),
            title: "test".into(),
            category: culprit_model::finding::Category::Queries,
            engines: vec![culprit_portable_roster::engine_ids::MSSQL],
            requires: vec![],
            description: String::new(),
        }
    }

    fn run_in(
        &self,
        snapshot: &culprit_core::SnapshotDraft,
        _engine: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<culprit_core::Finding> {
        if snapshot.id != self.original {
            self.entered.notify_one();
            let _ = self.release.lock().unwrap().recv_timeout(Duration::from_secs(5));
        }
        vec![]
    }
}

async fn audit_row(ws: &Workspace) -> culprit_workspace::AuditEntry {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let rows = ws.audit_log(2).unwrap();
            if !rows.is_empty() {
                assert_eq!(rows.len(), 1);
                return rows.into_iter().next().unwrap();
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap()
}

// Both bounded slots entering after the request guarantees its detached blocking code has also retired.
async fn drain_workers(ws: &Workspace) {
    let mut workers = Vec::new();
    for _ in 0..2 {
        let (entered, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let task = tokio::spawn(ws.blocking().run(move || {
            let _ = entered.send(());
            let _ = wait.recv_timeout(Duration::from_secs(5));
            Ok(())
        }));
        ready.await.unwrap();
        workers.push((release, task));
    }
    for (release, task) in workers {
        drop(release);
        task.await.unwrap().unwrap();
    }
}

fn wait_for_saved_report(visible: impl Fn() -> bool) {
    let start = std::time::Instant::now();
    while !visible() {
        assert!(start.elapsed() < Duration::from_secs(5), "report writer did not publish");
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[tokio::test]
async fn dropped_scan_and_verify_audit_the_actual_report_commit() {
    for name in ["scan", "verify"] {
        for committed in [false, true] {
            let entered = Arc::new(Notify::new());
            let (release, wait) = std::sync::mpsc::channel();
            let check =
                PausedAnalysis { original: report().snapshot.id, entered: entered.clone(), release: wait.into() };
            let f =
                fixture_configured(&format!("settle-{name}-{committed}"), None, |ws| ws.with_check(Arc::new(check)));
            let server = server(&f, Options::default());
            let dir = f.ws.reports().directory("replay-demo").unwrap();
            let count = || reports::list(&dir).unwrap().reports.len();
            let before = count();
            let mut request = Box::pin(call(&server, name, json!({"connection":"replay-demo"})));
            tokio::select! {
                reply = &mut request => panic!("request finished before persistence: {reply:?}"),
                ready = tokio::time::timeout(Duration::from_secs(10),entered.notified()) => { ready.unwrap(); assert_eq!(count(), before); },
            }
            if committed {
                drop(release);
                // Keep this single-thread executor between polls while its blocking writer commits the report.
                wait_for_saved_report(|| count() > before);
                drop(request);
            } else {
                drop(request);
                drop(release);
            }
            let row = audit_row(&f.ws).await;
            drain_workers(&f.ws).await;
            assert_eq!(count(), before + usize::from(committed), "{name}");
            assert_eq!(row.tool, name);
            if committed {
                assert_eq!(row.outcome, AuditOutcome::Ok, "{name}: {:?}", row.message);
                assert_eq!(row.message.as_deref(), Some("The report was saved. The response was not delivered."));
            } else {
                assert_eq!(row.outcome, AuditOutcome::Error);
                assert_eq!(row.message.as_deref(), Some("query_failed: collection.cancelled"));
            }
        }
    }
}

async fn pending(ws: &Workspace) -> culprit_workspace::agent::ApprovalRequest {
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if let Some(request) = ws.pending_approvals().unwrap().pop() {
                return request;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn dropped_query_withdraws_approval_and_records_cleanup_failure() {
    for obstruct in [false, true] {
        let f = fixture(&format!("withdraw-{obstruct}"));
        f.ws.set_agent_access("replay-demo", AgentAccess::Query).unwrap();
        f.ws.pending_approvals().unwrap();
        let server = server(&f, Options::default());
        let mut call = Box::pin(call(&server, "run_query", json!({"connection":"replay-demo","sql":"SELECT 1"})));
        let request = tokio::select! { reply = &mut call => panic!("{reply:?}"), request = pending(&f.ws) => request };
        if obstruct {
            std::fs::create_dir(f.ws.paths().data.join("approvals").join(format!("{}.decision.json", request.id)))
                .unwrap();
        }
        drop(call);
        let row = audit_row(&f.ws).await;
        assert!(f.ws.pending_approvals().unwrap().is_empty());
        assert_eq!(row.outcome, AuditOutcome::Error);
        assert_eq!(row.sql.as_deref(), Some("SELECT ?"));
        assert_eq!(row.sql_len, Some("SELECT 1".len()));
        if obstruct {
            assert_eq!(row.message.as_deref(), Some("The operation was interrupted. A pending approval may remain."));
        } else {
            // The worker settles this cancellation while the runtime is still running.
            assert_eq!(row.message.as_deref(), Some("query_failed: collection.cancelled"));
        }
    }
}

const PRIVATE_READ_ERROR: &str = "private provider failure canary";

struct PausedRead {
    replay: Replay,
    entered: Arc<Notify>,
    release: Arc<Notify>,
    refuse: bool,
    steps: Arc<ReadSteps>,
}
#[derive(Default)]
struct ReadSteps {
    factories: std::sync::atomic::AtomicUsize,
    classifications: std::sync::atomic::AtomicUsize,
    runs: std::sync::atomic::AtomicUsize,
}

impl ReadSteps {
    fn counts(&self) -> [usize; 3] {
        use std::sync::atomic::Ordering::SeqCst;
        [self.factories.load(SeqCst), self.classifications.load(SeqCst), self.runs.load(SeqCst)]
    }
}

#[async_trait]
impl culprit_workspace::ScanSource for PausedRead {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(culprit_portable_roster::engine_ids::MSSQL)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        self.replay.probe().await
    }
    async fn acquire(&self, name: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        self.replay.acquire(name, options).await
    }
}

impl ProviderReads for PausedRead {}

#[async_trait]
impl culprit_workspace::QuerySession for PausedRead {
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        self.replay.explain(sql, mode).await
    }
    async fn live(&self) -> Result<LiveState> {
        self.replay.live().await
    }
    async fn run(&self, sql: &str, rows: usize) -> Result<ResultSet> {
        self.steps.runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.entered.notify_one();
        self.release.notified().await;
        if self.refuse {
            return Err(Error::database(ErrorCode::QueryFailed, culprit_model::error::DatabaseFailure::Other, None)
                .attach_native_detail(PRIVATE_READ_ERROR.into()));
        }
        let mut result = self.replay.run(sql, rows).await?;
        result.messages.push("private-result".repeat(8192));
        Ok(result)
    }
}

#[async_trait]
impl Provider for PausedRead {
    async fn statement_types(&self, sql: &str) -> Result<Option<Vec<culprit_workspace::ServerStatement>>> {
        self.steps.classifications.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.replay.statement_types(sql).await
    }
}

fn paused_read_factory(
    entered: &Arc<Notify>,
    release: &Arc<Notify>,
    refuse: bool,
) -> culprit_workspace::ProviderFactory {
    counted_read_factory(entered, release, refuse, Arc::default())
}

fn counted_read_factory(
    entered: &Arc<Notify>,
    release: &Arc<Notify>,
    refuse: bool,
    steps: Arc<ReadSteps>,
) -> culprit_workspace::ProviderFactory {
    let entered = entered.clone();
    let release = release.clone();
    let source = Arc::new(report());
    Arc::new(move |_: &_, _: _| {
        steps.factories.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Box::new(PausedRead {
            replay: Replay { report: source.clone() },
            entered: entered.clone(),
            release: release.clone(),
            refuse,
            steps: steps.clone(),
        }) as Box<dyn Provider>)
    }) as culprit_workspace::ProviderFactory
}

#[tokio::test]
async fn round_four_dropped_and_oversized_approved_reads_keep_their_receipt() {
    for dropped in [false, true] {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let factory = paused_read_factory(&entered, &release, false);
        let f = fixture_with_factory("settle-approved-read", Some(factory));
        f.ws.set_agent_access("replay-demo", AgentAccess::Query).unwrap();
        f.ws.pending_approvals().unwrap();
        let server = server(&f, Options::default());
        let mut call = Box::pin(call(&server, "run_query", json!({"connection":"replay-demo","sql":"SELECT 1"})));
        let request = tokio::select! { reply = &mut call => panic!("{reply:?}"), request = pending(&f.ws) => request };
        f.ws.decide_approval(&request.id, &request.hash, true).unwrap();
        tokio::select! { reply = &mut call => panic!("{reply:?}"), ready = tokio::time::timeout(Duration::from_secs(5),entered.notified()) => ready.unwrap() };
        assert!(f.ws.audit_log(1).unwrap().is_empty());
        if dropped {
            drop(call);
            release.notify_one();
        } else {
            release.notify_one();
            let (failed, body) = call.await;
            assert!(failed);
            assert_eq!(body["error"]["detail"]["delivery"], "capacity");
        }
        let row = audit_row(&f.ws).await;
        assert_eq!(row.outcome, AuditOutcome::Ok);
        assert_eq!(row.message.as_deref(), Some("The approved read completed. The response was not delivered."));
    }
}

#[derive(Clone, Copy, Debug)]
enum QueryGrantLoss {
    Stats,
    Off,
    Deleted,
    Replaced,
}

#[tokio::test]
async fn approved_read_requires_query_at_dispatch() {
    assert_approved_read_settlement(None, false).await;
}

#[tokio::test]
async fn approved_read_requires_query_at_delivery() {
    for loss in [QueryGrantLoss::Stats, QueryGrantLoss::Off, QueryGrantLoss::Deleted, QueryGrantLoss::Replaced] {
        for provider_failed in [false, true] {
            assert_approved_read_settlement(Some(loss), provider_failed).await;
        }
    }
}

async fn assert_approved_read_settlement(loss: Option<QueryGrantLoss>, provider_failed: bool) {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let factory = paused_read_factory(&entered, &release, provider_failed);
    let tag = format!("query-grant-during-read-{loss:?}-{provider_failed}");
    let fixture = fixture_with_factory(&tag, Some(factory));
    let ws = &fixture.ws;
    let alias = "replay-demo";
    ws.set_agent_access(alias, AgentAccess::Query).unwrap();
    ws.pending_approvals().unwrap();
    let server = server(&fixture, Options::default());
    let args = json!({"connection":alias,"sql":"SELECT 1"});
    let mut call = Box::pin(call(&server, "run_query", args.clone()));
    let request = tokio::select! { reply = &mut call => panic!("{reply:?}"), request = pending(ws) => request };
    if loss.is_none() {
        ws.set_agent_access(alias, AgentAccess::Stats).unwrap();
        release.notify_one();
    }
    ws.decide_approval(&request.id, &request.hash, true).unwrap();
    if let Some(loss) = loss {
        tokio::select! {
            reply = &mut call => panic!("{reply:?}"),
            ready = tokio::time::timeout(Duration::from_secs(5), entered.notified()) => ready.unwrap(),
        }
        match loss {
            QueryGrantLoss::Stats => {
                ws.set_agent_access(alias, AgentAccess::Stats).unwrap();
            }
            QueryGrantLoss::Off => {
                ws.set_agent_access(alias, AgentAccess::Off).unwrap();
            }
            QueryGrantLoss::Deleted => {
                let _ = ws.connections().remove(alias).unwrap();
            }
            QueryGrantLoss::Replaced => {
                ws.connections().rename(alias, "previous").unwrap();
                ws.connections()
                    .add(culprit_workspace::NewConnection {
                        name: alias.into(),
                        input: "mssql://reader@replacement.invalid/orders".into(),
                        auth: Some(culprit_model::AuthKind::PASSWORD),
                        ..Default::default()
                    })
                    .unwrap();
                ws.set_agent_access(alias, AgentAccess::Off).unwrap();
            }
        };
        release.notify_one();
    }
    let reply = call.await;
    assert!(reply.0, "{reply:?}");
    assert!(!reply.1.to_string().contains("private-"));
    if loss.is_some() {
        let expected = "The statement was sent before the connection changed and its result is withheld, so check the database before running it again.";
        let row = audit_row(ws).await;
        if provider_failed {
            assert_eq!(row.outcome, AuditOutcome::Error);
            assert_eq!(row.message.as_deref(), Some(expected));
        } else {
            assert_eq!(row.outcome, AuditOutcome::Ok);
            assert_eq!(row.message.as_deref(), Some(format!("The approved read completed. {expected}").as_str()));
        }
    } else {
        assert!(tokio::time::timeout(Duration::from_millis(10), entered.notified()).await.is_err());
    }
    if !matches!(loss, Some(QueryGrantLoss::Deleted)) {
        ws.set_agent_access(alias, AgentAccess::Off).unwrap();
    }
    assert_eq!(reply, super::call(&server, "run_query", args).await);
}

#[tokio::test]
async fn approved_read_requires_query_at_dispatch_and_delivery() {
    let start = &tokio::sync::Barrier::new(2);
    let matrix = |during_read| async move {
        tokio::time::timeout(Duration::from_secs(5), start.wait()).await.unwrap();
        assert_approved_read_requires_current_query(during_read).await;
    };
    tokio::join!(matrix(false), matrix(true));
}

async fn assert_approved_read_requires_current_query(downgrade_during_read: bool) {
    const NAME: &str = "replay-demo";
    let args = json!({"connection": NAME, "sql": "SELECT 1"});
    let phase = if downgrade_during_read { "delivery" } else { "dispatch" };
    let baseline = fixture(&format!("query-grant-{phase}-hidden"));
    let hidden_server = server(&baseline, Options::default());
    baseline.ws.set_agent_access(NAME, AgentAccess::Stats).unwrap();
    let (failed, stats) = call(&hidden_server, "run_query", args.clone()).await;
    assert!(failed);
    assert_eq!(stats["error"]["code"], "permission_denied");
    baseline.ws.set_agent_access(NAME, AgentAccess::Off).unwrap();
    let hidden = call(&hidden_server, "run_query", args.clone()).await;
    assert!(hidden.0);
    assert_eq!(hidden.1["error"]["code"], "not_found");
    baseline.ws.connections().remove(NAME).unwrap().report_retirement.unwrap();
    assert_eq!(call(&hidden_server, "run_query", args.clone()).await, hidden);

    let grants = [Some(AgentAccess::Stats), Some(AgentAccess::Off), None];
    for grant in grants.into_iter().chain(downgrade_during_read.then_some(Some(AgentAccess::Query))) {
        for refuse in [false, true] {
            if grant == Some(AgentAccess::Query) && !refuse {
                continue;
            }
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let steps = Arc::new(ReadSteps::default());
            let factory = counted_read_factory(&entered, &release, refuse, steps.clone());
            let f = fixture_with_factory(&format!("query-grant-{phase}-{grant:?}-{refuse}"), Some(factory));
            f.ws.set_agent_access(NAME, AgentAccess::Query).unwrap();
            let server = server(&f, Options::default());
            let mut query = Box::pin(call(&server, "run_query", args.clone()));
            let request = tokio::select! {
                reply = &mut query => panic!("{reply:?}"),
                request = pending(&f.ws) => request,
            };
            if downgrade_during_read {
                f.ws.decide_approval(&request.id, &request.hash, true).unwrap();
                tokio::select! {
                    reply = &mut query => panic!("{reply:?}"),
                    ready = tokio::time::timeout(Duration::from_secs(5), entered.notified()) => ready.unwrap(),
                }
            }
            match grant {
                // Even setting the same grant advances the saved route generation.
                Some(AgentAccess::Query) => {}
                Some(grant) => {
                    f.ws.set_agent_access(NAME, grant).unwrap();
                }
                None => {
                    f.ws.connections().remove(NAME).unwrap().report_retirement.unwrap();
                }
            }
            if !downgrade_during_read {
                // Both approval outcomes must be hidden after revocation.
                f.ws.decide_approval(&request.id, &request.hash, !refuse).unwrap();
            }
            release.notify_one();
            let reply = tokio::time::timeout(Duration::from_secs(5), query).await.unwrap();
            let expected_steps = if downgrade_during_read { [1, 1, 1] } else { [0, 0, 0] };
            assert_eq!(steps.counts(), expected_steps, "{phase}, grant={grant:?}, native error={refuse}");
            if grant == Some(AgentAccess::Query) {
                assert!(reply.0);
                assert!(
                    reply.1["error"]["native_detail"]
                        .as_str()
                        .is_some_and(|detail| detail.contains(PRIVATE_READ_ERROR))
                );
                continue;
            }
            assert!(!reply.1.to_string().contains(PRIVATE_READ_ERROR), "{reply:?}");
            assert_eq!(reply, hidden, "grant={grant:?}, native error={refuse}");
        }
    }
}

#[tokio::test]
async fn approved_read_hides_a_real_outer_timeout_after_a_query_downgrade() {
    const NAME: &str = "replay-demo";
    async fn attempt(downgrade: bool) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let steps = Arc::new(ReadSteps::default());
        let factory = counted_read_factory(&entered, &release, false, steps.clone());
        let f = fixture_with_factory(&format!("query-grant-timeout-{downgrade}"), Some(factory));
        let args = json!({"connection": NAME, "sql": "SELECT 1"});
        f.ws.set_agent_access(NAME, AgentAccess::Off).unwrap();
        let server = server(&f, Options::default());
        let hidden = call(&server, "run_query", args.clone()).await;
        assert!(hidden.0);
        f.ws.set_agent_access(NAME, AgentAccess::Query).unwrap();

        let mut query = Box::pin(call(&server, "run_query", args));
        let request = tokio::select! {
            reply = &mut query => panic!("{reply:?}"),
            request = pending(&f.ws) => request,
        };
        f.ws.decide_approval(&request.id, &request.hash, true).unwrap();
        tokio::select! {
            reply = &mut query => panic!("{reply:?}"),
            ready = tokio::time::timeout(Duration::from_secs(5), entered.notified()) => ready.unwrap(),
        }
        if downgrade {
            f.ws.set_agent_access(NAME, AgentAccess::Stats).unwrap();
        }

        // Retain the native notification so only the deadline can release the call. The clock of this runtime jumps there.
        // The server gets its time to confirm the end first: whoever leaves before that never learns whether it stopped.
        let deadline = culprit_model::limits::QUERY_TIMEOUT + culprit_model::limits::SETTLEMENT_ALLOWANCE;
        tokio::time::pause();
        tokio::time::advance(deadline - Duration::from_secs(1)).await;
        tokio::select! { biased; reply = &mut query => panic!("{reply:?}"), () = std::future::ready(()) => () }
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        let reply = tokio::time::timeout(Duration::from_secs(5), query).await.unwrap();
        assert_eq!(steps.counts(), [1, 1, 1]);
        if downgrade {
            assert_eq!(reply, hidden);
        } else {
            assert!(reply.0);
            assert_eq!(
                reply.1["error"]["message"],
                culprit_model::t!("collection.cancellation_unconfirmed"),
                "nobody has confirmed the end, so nothing else would be true"
            );
        }
    }

    attempt(false).await;
    attempt(true).await;
}

#[test]
fn round_four_once_polled_request_is_owned_before_spawn() {
    let f = fixture("shutdown-before-spawn");
    let server = server(&f, Options::default());
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let request = call(&server, "mark", json!({"connection":"replay-demo","text":"deploy"}));
        tokio::pin!(request);
        tokio::select! { biased; _ = &mut request => panic!("worker has not run"), _ = std::future::ready(()) => () }
    });
    drop(runtime);
    let rows = f.ws.audit_log(2).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].message, Some(culprit_model::error_detail::CollectionStop::Cancelled.error().message));
    assert!(rows[0].connection.is_none());
    assert!(f.ws.timeline().marks("replay-demo").unwrap().is_empty());
}

#[test]
fn round_four_shutdown_settles_the_published_approval() {
    for obstruct in [false, true] {
        let f = fixture(&format!("shutdown-approval-{obstruct}"));
        f.ws.set_agent_access("replay-demo", AgentAccess::Query).unwrap();
        f.ws.pending_approvals().unwrap();
        let server = server(&f, Options::default());
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let queue = f.ws.paths().data.join("approvals");
        let parked = queue.with_file_name("parked-approvals");
        let approval = runtime.block_on(async {
            let request = call(&server, "run_query", json!({"connection":"replay-demo","sql":"SELECT 1"}));
            tokio::pin!(request);
            let approval =
                tokio::select! { _=&mut request => panic!("approval expected"), approval=pending(&f.ws)=>approval };
            if obstruct {
                std::fs::rename(&queue, &parked).unwrap();
                std::fs::write(&queue, b"blocked").unwrap();
            }
            approval
        });
        drop(runtime);
        let rows = f.ws.audit_log(2).unwrap();
        assert_eq!(rows.len(), 1);
        if obstruct {
            std::fs::remove_file(&queue).unwrap();
            std::fs::rename(&parked, &queue).unwrap();
            assert_eq!(f.ws.pending_approvals().unwrap()[0].id, approval.id);
        } else {
            assert!(f.ws.pending_approvals().unwrap().is_empty());
        }
        assert_eq!(
            rows[0].message,
            Some(if obstruct {
                "The operation was interrupted. A pending approval may remain.".into()
            } else {
                culprit_model::error_detail::CollectionStop::Cancelled.error().message
            })
        );
    }
}

#[tokio::test]
async fn round_four_saved_report_survives_latest_pointer_failure() {
    for dropped in [false, true] {
        let entered = Arc::new(Notify::new());
        let (release, wait) = std::sync::mpsc::channel();
        let check = PausedAnalysis { original: report().snapshot.id, entered: entered.clone(), release: wait.into() };
        let f = fixture_configured("partial-scan", None, |ws| ws.with_check(Arc::new(check)));
        let dir = f.ws.reports().directory("replay-demo").unwrap();
        let before = reports::list(&dir).unwrap().reports.len();
        let server = server(&f, Options::default());
        let mut request = Box::pin(call(&server, "scan", json!({"connection":"replay-demo"})));
        tokio::select! {reply=&mut request=>panic!("before persistence: {reply:?}"), _=entered.notified()=>()}
        let bad = dir.join("latest.json");
        std::fs::remove_file(&bad).unwrap();
        std::fs::create_dir(&bad).unwrap();
        release.send(()).unwrap();
        if dropped {
            wait_for_saved_report(|| reports::list(&dir).unwrap().reports.len() > before);
            drop(request);
        } else {
            let (failed, body) = request.await;
            assert!(failed, "{body}");
        }
        assert_eq!(reports::list(&dir).unwrap().reports.len(), before + 1);
        let row = audit_row(&f.ws).await;
        assert_eq!(row.outcome, AuditOutcome::Error);
        let fixed = "The report was saved. Report publication did not finish.";
        let suffix = if dropped { " The response was not delivered." } else { "" };
        assert_eq!(row.message, Some(format!("{fixed}{suffix}")));
    }
}

struct Metrics {
    calls: std::sync::atomic::AtomicUsize,
    service: String,
    summary: String,
}
#[async_trait]
impl culprit_cloud::MetricsProvider for Metrics {
    fn name(&self) -> &str {
        "test-metrics"
    }
    fn recognizes(&self, _: &culprit_cloud::CloudConnection) -> bool {
        true
    }
    async fn resolve(&self, _: &culprit_cloud::CloudConnection) -> Result<Value> {
        Ok(Value::Null)
    }
    async fn read(&self, _: &Value, start: f64, end: f64) -> Result<culprit_model::cloud::CloudSignals> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let iso = |t: f64| chrono::DateTime::from_timestamp(t as i64, 0).unwrap().to_rfc3339();
        Ok(culprit_model::cloud::CloudSignals {
            provider: culprit_model::cloud::CloudProvider::Azure,
            service: self.service.clone(),
            resource: "fixture".into(),
            tier: None,
            start: iso(start),
            end: iso(end),
            period_seconds: 60,
            summary: self.summary.clone(),
            series: vec![],
            episodes: vec![],
            notes: vec![],
            fetched_at: iso(end),
        })
    }
}

#[tokio::test]
async fn round_four_cloud_cache_writes_hits_and_write_failures_are_distinct() {
    for (large, obstruct) in [(true, false), (false, false), (false, true)] {
        let metrics = Arc::new(Metrics {
            calls: 0.into(),
            service: if large { "X".repeat(70_000) } else { "fixture".into() },
            summary: "sample".into(),
        });
        let f = fixture_configured(&format!("cloud-{large}-{obstruct}"), None, |ws| {
            ws.with_cloud_metrics_provider(metrics.clone())
        });
        let server = server(&f, Options::default());
        let cache = f.ws.reports().directory("replay-demo").unwrap().join("cloud.json");
        if obstruct {
            std::fs::create_dir(&cache).unwrap();
        }
        for read in 1..=2 {
            let (err, body) = call(&server, "cloud_metrics", json!({"connection":"replay-demo","hours":1})).await;
            assert_eq!(err, large, "{body}");
            if err {
                assert_eq!(body["error"]["detail"]["delivery"], "capacity");
            }
            assert_eq!(cache.is_file(), !obstruct);
            assert_eq!(metrics.calls.load(std::sync::atomic::Ordering::SeqCst), if obstruct { read } else { 1 });
            let row = f.ws.audit_log(1).unwrap().pop().unwrap();
            assert_eq!(row.outcome, AuditOutcome::Ok);
            let note = if obstruct {
                "The measurements were not cached."
            } else if read == 1 {
                "The measurements were cached."
            } else {
                "The measurements came from the cache."
            };
            let suffix = if large { " The response was not delivered." } else { "" };
            assert_eq!(row.message, Some(format!("{note}{suffix}")));
        }
    }
}

#[tokio::test]
async fn round_four_oversized_saved_reports_record_success() {
    let mut replay = report();
    replay.snapshot.server.product = "oversized-product".repeat(8192);
    let source = Arc::new(replay);
    let factory: culprit_workspace::ProviderFactory =
        Arc::new(move |_, _| Ok(Box::new(Replay { report: source.clone() })));
    let f = fixture_with_factory("oversized-effects", Some(factory));
    // Stats withholds both the original banner and caller ids. Exercise the output cap after
    // persistence on the grant that actually publishes these intentionally large fields.
    f.ws.set_agent_access("replay-demo", AgentAccess::Query).unwrap();
    let server = server(&f, Options::default());
    let dir = f.ws.reports().directory("replay-demo").unwrap();
    let mut wrong = Vec::new();
    for (name, args) in [
        ("scan", json!({"connection":"replay-demo"})),
        ("verify", json!({"connection":"replay-demo","finding_ids":["private-output".repeat(8192)]})),
    ] {
        let before = reports::list(&dir).unwrap().reports.len();
        let (_, body) = call(&server, name, args).await;
        assert_eq!(body["error"]["detail"]["delivery"], "capacity", "{name}: {body}");
        assert_eq!(reports::list(&dir).unwrap().reports.len(), before + 1);
        let row = f.ws.audit_log(1).unwrap().pop().unwrap();
        if row.outcome != AuditOutcome::Ok
            || row.message.as_deref() != Some("The report was saved. The response was not delivered.")
        {
            wrong.push((name, row.outcome, row.message));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

#[tokio::test]
async fn round_four_timeline_and_comparison_record_the_cloud_cache_owner() {
    for name in ["events", "what_changed"] {
        let metrics = Arc::new(Metrics { calls: 0.into(), service: "fixture".into(), summary: "sample".into() });
        let f =
            fixture_configured(&format!("cloud-{name}"), None, |ws| ws.with_cloud_metrics_provider(metrics.clone()));
        let server = server(&f, Options::default());
        let cache = f.ws.reports().directory("replay-demo").unwrap().join("cloud.json");
        for note in ["The measurements were cached.", "The measurements came from the cache."] {
            let (err, body) = call(&server, name, json!({"connection":"replay-demo"})).await;
            assert!(!err, "{name}: {body}");
            assert!(cache.is_file(), "{name}");
            assert_eq!(metrics.calls.load(std::sync::atomic::Ordering::SeqCst), 1, "{name}");
            let row = f.ws.audit_log(1).unwrap().pop().unwrap();
            assert_eq!(row.outcome, AuditOutcome::Ok);
            assert_eq!(row.message.as_deref(), Some(note), "{name}");
        }
    }
}

#[tokio::test]
async fn round_four_failed_history_backfill_does_not_change_the_timeline_or_its_audit() {
    let f = fixture("history-backfill-effect");
    let server = server(&f, Options::default());
    let snapshot = report().snapshot;
    let at = chrono::DateTime::parse_from_rfc3339(&snapshot.taken_at).unwrap();
    let args = json!({"connection":"replay-demo","since": (at-chrono::Duration::minutes(1)).to_rfc3339(),"until": (at+chrono::Duration::minutes(1)).to_rfc3339()});
    let path = f.ws.reports().directory("replay-demo").unwrap().join(format!("{}.events.json", snapshot.id));
    assert!(!path.exists());
    let first = call(&server, "events", args.clone()).await;
    assert!(!first.0, "{}", first.1);
    assert!(path.is_file());
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(call(&server, "events", args).await, first);
    assert!(path.is_dir());
    let rows = f.ws.audit_log(2).unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row.outcome, AuditOutcome::Ok);
        assert_eq!(row.message, None);
    }
}

#[test]
fn round_four_shutdown_during_an_unsettled_approved_read_records_interruption() {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let f = fixture_with_factory("shutdown-approved-read", Some(paused_read_factory(&entered, &release, false)));
    f.ws.set_agent_access("replay-demo", AgentAccess::Query).unwrap();
    f.ws.pending_approvals().unwrap();
    let server = server(&f, Options::default());
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let request = call(&server, "run_query", json!({"connection":"replay-demo","sql":"SELECT 1"}));
        tokio::pin!(request);
        let approval =
            tokio::select! { _=&mut request=>panic!("expected approval"), approval=pending(&f.ws)=>approval };
        f.ws.decide_approval(&approval.id, &approval.hash, true).unwrap();
        tokio::select! { _=&mut request=>panic!("read cannot complete"), _=entered.notified()=>() };
    });
    drop(runtime);
    let rows = f.ws.audit_log(2).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, AuditOutcome::Error);
    assert_eq!(rows[0].message.as_deref(), Some("The operation was interrupted. A pending approval may remain."));
}

#[tokio::test]
async fn round_four_scans_record_new_sqlite_query_log_links_even_when_collection_fails() {
    for (name, broken) in [("scan", false), ("scan", true), ("verify", true)] {
        let f = fixture(&format!("new-query-log-{name}"));
        let database = f.dir.join("production.sqlite3");
        let bytes: &[u8] = if broken { b"invalid sqlite file" } else { b"" };
        std::fs::write(&database, bytes).unwrap();
        let connection = "file-demo";
        f.ws.connections()
            .add(NewConnection {
                name: connection.into(),
                engine: Some(culprit_portable_roster::engine_ids::SQLITE),
                input: database.display().to_string().into(),
                auth: Some(AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        assert!(f.ws.connections().get(connection).unwrap().query_log.is_none());
        let log = f.dir.join("production.jsonl");
        std::fs::write(&log, br#"{"sql":"SELECT 1","ms":1}"#).unwrap();
        let dir = f.ws.reports().directory(connection).unwrap();
        let report = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap();
        reports::save_for_connection(&f.ws, connection, &report).unwrap();
        let count = reports::list(&dir).unwrap().reports.len();
        let (failed, body) = call(&server(&f, Options::default()), name, json!({"connection":connection})).await;
        assert_eq!(failed, broken, "{name}: {body}");
        assert_eq!(f.ws.connections().get(connection).unwrap().query_log.as_deref(), log.to_str());
        assert_eq!(reports::list(&dir).unwrap().reports.len(), count + usize::from(!broken));
        let row = audit_row(&f.ws).await;
        assert_eq!(row.outcome, if broken { AuditOutcome::Error } else { AuditOutcome::Ok });
        assert_eq!(
            row.message.as_deref(),
            Some(if broken {
                "The query log was linked to the connection. Report publication did not finish."
            } else {
                "The query log was linked to the connection. The report was saved."
            })
        );
    }
}
