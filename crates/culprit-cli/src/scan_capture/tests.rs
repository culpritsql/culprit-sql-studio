//! This is a local ownership/integration proof over controlled native-shaped facts, not native cost qualification.

use culprit_model::{error::Result, error_detail::DeliveryProblem, limits::OperationGuard};
use culprit_protocol::provider_observation::ProviderReadKind;
mod change_capture;
mod hyperscale_log_components;
mod numa_nodes;
mod tempdb_metadata_memory;
use super::*;
use clap::Parser;
use culprit_core::{LiveState, SnapshotDraft as Snapshot};
use culprit_model::{
    AuthKind, ServerInfo, error_detail::CollectionStop, interactive::ExplainMode, snapshot_options::SnapshotOptions,
};
use culprit_mssql_portable::capture::LabelledSection;
use culprit_native_collector::collector::analytical::test_support::LocalCaptureFixture;
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::SourceShutdown;
use culprit_workspace::fixture_admission::cases::MemoryClerkCase;
use culprit_workspace::fixture_admission::recorded::memory_clerk_evidence;
use culprit_workspace::{
    LocalCaptureIdTask, LocalCapturedAnalysis, NewConnection, Provider, ProviderCall, ProviderOperationObservation,
    ProviderReads, ProviderRegistration,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio::sync::Notify;

const fn mssql_attachment(kind: culprit_mssql::own_reports::MssqlReportKind) -> ScanAttachment {
    ScanAttachment::own(culprit_core::EngineReportKind::Mssql(kind))
}

const MEMORY_CLERKS_ATTACHMENT: ScanAttachment =
    mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::MemoryClerks);

fn clerk_original(observation_id: &str) -> CapturedOriginal<'_> {
    CapturedOriginal { observation_id, attachment: MEMORY_CLERKS_ATTACHMENT }
}

fn args(values: &[&str]) -> std::result::Result<crate::ScanArgs, clap::Error> {
    let cli = crate::Cli::try_parse_from([&["culprit", "scan", "local-evidence"], values].concat())?;
    let crate::Command::Scan(args) = cli.command else { panic!("scan command") };
    Ok(args)
}

#[test]
fn attaching_originals_requires_both_explicit_flags_and_preserves_independent_scan_and_log_options() {
    assert!(args(&["--evidence-outbox", "outbox"]).is_err());
    assert!(args(&["--memory-clerks-capture", "observation"]).is_err());
    let parsed = args(&[
        "--evidence-outbox",
        "outbox",
        "--memory-clerks-capture",
        "observation",
        "--window",
        "6h",
        "--top",
        "12",
        "--plans",
        "3",
        "--query-log",
        "framework.jsonl",
    ])
    .unwrap();
    assert_eq!(parsed.captured.evidence_outbox, Some(PathBuf::from("outbox")));
    assert_eq!(parsed.captured.original().map(|original| original.observation_id), Some("observation"));
    assert_eq!(parsed.snapshot_options().window_in_minutes(), 360);
    assert_eq!(parsed.snapshot_options().top_queries, 12);
    assert_eq!(parsed.snapshot_options().plans, 3);
    assert_eq!(parsed.query_log, Some(PathBuf::from("framework.jsonl")));
    assert!(!parsed.snapshot_options().collect_shared_resources, "attachment is not a collection opt-in");
    let ordinary = args(&[]).unwrap();
    assert!(ordinary.captured.evidence_outbox.is_none());
    assert!(ordinary.captured.original().is_none());
}

/// Each engine lists its own. Here they are together, as a person sees them.
#[test]
fn each_saved_capture_that_a_scan_can_carry_has_its_own_option() {
    let names: Vec<_> = ScanAttachment::options().map(|option| option.name).collect();
    let expected = [
        "source-overhead-capture",
        "cdc-capture",
        "change-feed-capture",
        "hyperscale-log-components-capture",
        "memory-clerks-capture",
        "numa-nodes-capture",
        "pool-settings-capture",
        "tempdb-metadata-memory-capture",
        "managed-instance-resources-capture",
    ];
    assert_eq!(names, expected);
    for option in ScanAttachment::options() {
        let flag = format!("--{}", option.name);
        let parsed = args(&["--evidence-outbox", "outbox", &flag, "observation"]).unwrap();
        let original = parsed.captured.original().unwrap();
        assert_eq!(
            (original.observation_id, original.attachment.analysis()),
            ("observation", option.attachment.analysis())
        );
    }
}

#[derive(Default)]
struct PendingScan {
    started: Notify,
    factories: AtomicUsize,
    polls: AtomicUsize,
    dropped: AtomicUsize,
}
struct PendingSnapshot(Arc<PendingScan>);
impl Drop for PendingSnapshot {
    fn drop(&mut self) {
        self.0.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

struct ScanProvider(Arc<AtomicUsize>, Option<Arc<PendingScan>>, Option<&'static str>);
#[async_trait::async_trait]
impl culprit_workspace::ScanSource for ScanProvider {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(culprit_portable_roster::engine_ids::MSSQL)).unwrap()
    }
    fn source_shutdown(&self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Ok(serde_json::from_str::<Snapshot>(include_str!("../../../../fixtures/mssql-demo.json")).unwrap().server)
    }
    async fn acquire(&self, _: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        self.0.fetch_add(1, Ordering::SeqCst);
        if let Some(pending) = &self.1 {
            let _owner = PendingSnapshot(pending.clone());
            pending.started.notify_one();
            return std::future::poll_fn(|_| {
                pending.polls.fetch_add(1, Ordering::SeqCst);
                std::task::Poll::Pending
            })
            .await;
        }
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        snapshot.options = Some(options.clone());
        // Only the new database-scoped control supplies this independent synthetic native identity.
        snapshot.identity.as_mut().unwrap().incarnation = self.2.map(str::to_owned);
        culprit_core::SnapshotAcquisition::from_snapshot(snapshot)
    }
}

impl ProviderReads for ScanProvider {}

#[async_trait::async_trait]
impl culprit_workspace::QuerySession for ScanProvider {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        panic!("no application execution")
    }
    async fn live(&self) -> Result<LiveState> {
        panic!("no activity acquisition")
    }
    async fn run(&self, _: &str, _: usize) -> Result<culprit_model::interactive::ResultSet> {
        panic!("no application execution")
    }
}

impl Provider for ScanProvider {}
async fn snapshot_on(
    workspace: &Workspace,
    source: culprit_core::telemetry::CollectionDescription,
    rows: Vec<culprit_core::telemetry::TelemetryRecord>,
) -> LocalCaptureFixture {
    let saved = culprit_workspace::store::Store::new(workspace.paths()).get("local-evidence").unwrap();
    let route =
        culprit_native_collector::collector::outbox::CaptureRoute { id: &saved.id, generation: &saved.generation };
    LocalCaptureFixture::with_shutdown_on(source, rows, SourceShutdown::Quiescent, route).await
}

fn workspace(calls: Arc<AtomicUsize>, pending: Option<Arc<PendingScan>>) -> (tempfile::TempDir, Workspace) {
    workspace_with_incarnation(calls, pending, None)
}
fn workspace_with_incarnation(
    calls: Arc<AtomicUsize>,
    pending: Option<Arc<PendingScan>>,
    incarnation: Option<&'static str>,
) -> (tempfile::TempDir, Workspace) {
    let home = tempfile::tempdir().unwrap();
    let workspace = Workspace::create_in(
        home.path().join("workspace"),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        std::sync::Arc::new(culprit_workspace::secrets::Memory::default()),
    )
    .unwrap()
    .with_provider(
        culprit_portable_roster::engine_ids::MSSQL,
        ProviderRegistration::new(
            culprit_portable_roster::engine_ids::MSSQL,
            Arc::new(move |_, _context| {
                if let Some(pending) = &pending {
                    pending.factories.fetch_add(1, Ordering::SeqCst);
                }
                Ok(Box::new(ScanProvider(calls.clone(), pending.clone(), incarnation)) as Box<dyn Provider>)
            }),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            vec![],
        )
        .unwrap(),
    )
    .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "local-evidence".into(),
            input: "Server=fixture.invalid;Database=fixture".into(),
            engine: Some(culprit_portable_roster::engine_ids::MSSQL),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    (home, workspace)
}

#[tokio::test]
async fn actual_cli_scan_attachment_saves_original_shared_capture_for_offline_default_host_reanalysis() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let calls = Arc::new(AtomicUsize::new(0));
    let (_home, workspace) = workspace(calls.clone(), None);
    let mut fixture = snapshot_on(&workspace, source.clone(), rows).await;
    drop(fixture.outbox.take());
    let parsed = args(&[
        "--evidence-outbox",
        fixture.directory.to_str().unwrap(),
        "--memory-clerks-capture",
        &fixture.manifest.capture.observation_id,
        "--window",
        "6h",
        "--plans",
        "0",
    ])
    .unwrap();
    let report = observed_scan(&workspace, &parsed).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(report.snapshot.options.as_ref().unwrap().window_in_minutes(), 360);
    assert_eq!(report.snapshot.options.as_ref().unwrap().plans, 0);
    let original = culprit_mssql::facts::scan::saved_section(&report.snapshot, LabelledSection::MemoryClerks).unwrap();
    assert_eq!(original.description, source);
    assert_eq!(original.observations.len(), 3, "unrelated source body is retained too");
    assert_eq!(original.origin.capture.capture, fixture.manifest.capture);
    let clerks = report.sections.section("memory_clerks").unwrap();
    assert_eq!(clerks.value("source_rows").unwrap().shown(), "2");
    assert_eq!(clerks.body.entries[0].value("pages_kb").unwrap().shown(), "9007199254740993");
    let path = workspace.reports().directory("local-evidence").unwrap().join(format!("{}.json", report.snapshot.id));
    let no_source = Workspace::open_in(
        fixture.directory.parent().unwrap().join("offline-workspace"),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .with_provider(
        culprit_portable_roster::engine_ids::MSSQL,
        ProviderRegistration::new(
            culprit_portable_roster::engine_ids::MSSQL,
            Arc::new(|_, _context| panic!("saved report reanalysis must not construct a provider")),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            vec![],
        )
        .unwrap(),
    )
    .unwrap();
    let reopened = no_source.reports().analyze_file(&path).unwrap();
    assert_eq!(
        culprit_mssql::facts::scan::saved_section(&reopened.snapshot, LabelledSection::MemoryClerks),
        Some(original)
    );
    assert_eq!(reopened.sections.section("memory_clerks"), Some(clerks));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_corrupt_local_capture_refuses_the_cli_action_before_the_normal_scan() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let calls = Arc::new(AtomicUsize::new(0));
    let (_home, workspace) = workspace(calls.clone(), None);
    let mut fixture = snapshot_on(&workspace, source, rows).await;
    let file = fixture.capture_directory.join(&fixture.manifest.files[0].file);
    std::fs::write(file, b"{}\n").unwrap();
    drop(fixture.outbox.take());
    let parsed = args(&[
        "--evidence-outbox",
        fixture.directory.to_str().unwrap(),
        "--memory-clerks-capture",
        &fixture.manifest.capture.observation_id,
    ])
    .unwrap();
    assert!(observed_scan(&workspace, &parsed).await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(workspace.reports().history("local-evidence").unwrap().reports.is_empty());
}

struct AwaitedReader {
    started: Notify,
    release: Notify,
    settled: AtomicUsize,
}
impl LocalCaptureIdReader for AwaitedReader {
    fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(5)
    }
    fn analyze<'a>(&'a self, request: LocalCaptureByIdRequest<'a>) -> LocalCaptureIdTask<'a> {
        Box::pin(async move {
            self.started.notify_one();
            self.release.notified().await;
            assert!(request.operation.is_cancelled());
            self.settled.fetch_add(1, Ordering::SeqCst);
            Err(CollectionStop::CancellationUnconfirmed.error())
        })
    }
}

#[tokio::test]
async fn local_cli_cancellation_awaits_the_same_reader_and_preserves_unconfirmed_failure() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let (_home, workspace) = workspace(Arc::new(AtomicUsize::new(0)), None);
    let fixture = snapshot_on(&workspace, source, rows).await;
    let reader = AwaitedReader { started: Notify::new(), release: Notify::new(), settled: AtomicUsize::new(0) };
    let cancellation = CancellationToken::new();
    let route = workspace.capture_local_scan("local-evidence", MEMORY_CLERKS_ATTACHMENT).unwrap();
    let reading = read(&route, &reader, &fixture.manifest.capture.observation_id, &cancellation);
    let signal = async {
        reader.started.notified().await;
        Ok(())
    };
    let stopping = crate::collection_shutdown::with_signal(&cancellation, reading, signal);
    tokio::pin!(stopping);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(10), &mut stopping).await.is_err());
    assert!(cancellation.is_cancelled());
    assert_eq!(reader.settled.load(Ordering::SeqCst), 0);
    reader.release.notify_one();
    let error = stopping.await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(reader.settled.load(Ordering::SeqCst), 1);
}

struct CompletedReader {
    result: Mutex<Option<LocalCaptureById>>,
    cancellation_on_completion: CancellationToken,
}
impl LocalCaptureIdReader for CompletedReader {
    fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(5)
    }
    fn analyze<'a>(&'a self, _: LocalCaptureByIdRequest<'a>) -> LocalCaptureIdTask<'a> {
        Box::pin(async move {
            self.cancellation_on_completion.cancel();
            Ok(self.result.lock().unwrap().take().unwrap())
        })
    }
}

async fn original(workspace: &Workspace, fixture: &LocalCaptureFixture) -> LocalCaptureById {
    let reader = OutboxLocalCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let route = workspace.capture_local_scan("local-evidence", MEMORY_CLERKS_ATTACHMENT).unwrap();
    read(&route, &reader, &fixture.manifest.capture.observation_id, &CancellationToken::new()).await.unwrap()
}

#[tokio::test]
async fn simultaneous_local_success_and_cancellation_cannot_enter_the_scan_factory() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let pending = Arc::new(PendingScan::default());
    let (_home, workspace) = workspace(Arc::new(AtomicUsize::new(0)), Some(pending.clone()));
    let fixture = snapshot_on(&workspace, source, rows).await;
    let cancellation = CancellationToken::new();
    let reader = CompletedReader {
        result: Mutex::new(Some(original(&workspace, &fixture).await)),
        cancellation_on_completion: cancellation.clone(),
    };
    let error = observed_captured_scan(
        &workspace,
        &args(&[]).unwrap(),
        &reader,
        clerk_original(&fixture.manifest.capture.observation_id),
        &cancellation,
    )
    .await
    .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert_eq!(pending.factories.load(Ordering::SeqCst), 0);
    assert!(workspace.reports().history("local-evidence").unwrap().reports.is_empty());
}

#[tokio::test]
async fn cancellation_between_the_local_read_and_dispatch_does_not_construct_the_scan_future() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let pending = Arc::new(PendingScan::default());
    let (_home, workspace) = workspace(Arc::new(AtomicUsize::new(0)), Some(pending.clone()));
    let fixture = snapshot_on(&workspace, source, rows).await;
    let captured = original(&workspace, &fixture).await;
    assert!(matches!(captured.analysis(), LocalCapturedAnalysis::Snapshot(_)));
    let route = workspace.capture_local_scan("local-evidence", MEMORY_CLERKS_ATTACHMENT).unwrap();
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let mut constructed = false;
    let options = SnapshotOptions::default();
    let error = scan_until_cancelled(&cancellation, || {
        constructed = true;
        observe(&workspace, async |operation| route.attach(&options, None, captured, operation).await)
    })
    .await
    .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert!(!constructed);
    assert_eq!(pending.factories.load(Ordering::SeqCst), 0);
    assert!(!workspace.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn an_already_ready_signal_precedes_even_an_immediately_ready_local_original() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let pending = Arc::new(PendingScan::default());
    let (_home, workspace) = workspace(Arc::new(AtomicUsize::new(0)), Some(pending.clone()));
    let fixture = snapshot_on(&workspace, source, rows).await;
    let cancellation = CancellationToken::new();
    let reader = CompletedReader {
        result: Mutex::new(Some(original(&workspace, &fixture).await)),
        cancellation_on_completion: CancellationToken::new(),
    };
    let parsed = args(&[]).unwrap();
    let action = observed_captured_scan(
        &workspace,
        &parsed,
        &reader,
        clerk_original(&fixture.manifest.capture.observation_id),
        &cancellation,
    );
    let error = crate::collection_shutdown::with_signal(&cancellation, action, async { Ok(()) }).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert_eq!(pending.factories.load(Ordering::SeqCst), 0);
    assert!(!workspace.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn one_signal_owner_retires_the_same_pending_scan_and_keeps_durable_native_debt() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let pending = Arc::new(PendingScan::default());
    let calls = Arc::new(AtomicUsize::new(0));
    let (_home, workspace) = workspace(calls.clone(), Some(pending.clone()));
    let fixture = snapshot_on(&workspace, source, rows).await;
    let reader = OutboxLocalCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let cancellation = CancellationToken::new();
    let parsed = args(&[]).unwrap();
    let action = observed_captured_scan(
        &workspace,
        &parsed,
        &reader,
        clerk_original(&fixture.manifest.capture.observation_id),
        &cancellation,
    );
    let signal = async {
        pending.started.notified().await;
        Ok(())
    };
    let error = crate::collection_shutdown::with_signal(&cancellation, action, signal).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(pending.dropped.load(Ordering::SeqCst), 1);
    assert_eq!(
        pending.polls.load(Ordering::SeqCst),
        1,
        "acknowledged cancellation must not poll native follow-up work"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(workspace.collection_admission_status().await.unwrap().source_quiescence_required);
    assert!(
        crate::scan_capture::tests::observe(&workspace, async |operation| workspace
            .scan("local-evidence", &SnapshotOptions::default(), operation)
            .await)
        .await
        .is_err()
    );
    assert_eq!(pending.factories.load(Ordering::SeqCst), 1, "retirement must not authorize replacement native work");
    assert!(workspace.reports().history("local-evidence").unwrap().reports.is_empty());
}

#[tokio::test]
async fn simultaneous_native_failure_and_cancellation_preserves_the_native_error() {
    let cancellation = CancellationToken::new();
    let error = scan_until_cancelled(&cancellation, || async {
        cancellation.cancel();
        Err::<Box<Report>, _>(CollectionStop::SourceChanged.error())
    })
    .await
    .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
}

#[tokio::test]
async fn a_signal_delivery_error_does_not_replace_the_original_unconfirmed_reader_failure() {
    let cancellation = CancellationToken::new();
    let error = crate::collection_shutdown::with_signal(
        &cancellation,
        async {
            cancellation.cancelled().await;
            Err::<(), _>(CollectionStop::CancellationUnconfirmed.error())
        },
        async { Err(culprit_model::error::Error::internal("controlled signal delivery failure")) },
    )
    .await
    .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
}

async fn observed_captured_scan(
    workspace: &Workspace,
    args: &crate::ScanArgs,
    reader: &dyn LocalCaptureIdReader,
    original: CapturedOriginal<'_>,
    cancellation: &CancellationToken,
) -> Result<Box<Report>> {
    let owner = workspace.begin_provider_read(ProviderReadKind::Scan)?;
    let connections = workspace.connections();
    let selected = connections.select(&args.connection)?;
    let source = workspace.local_saved_report_for(&selected)?;
    let result = super::captured_scan(&source, args, reader, original, cancellation, owner.operation()?).await;
    owner.finish_call(result).into_result()
}
async fn observe<T>(
    workspace: &Workspace,
    start: impl std::ops::AsyncFnOnce(ProviderOperationObservation) -> Result<ProviderCall<T>>,
) -> Result<T> {
    let owner = workspace.begin_provider_read(ProviderReadKind::Scan)?;
    let result = start(owner.operation()?).await;
    owner.finish_call(result).into_result()
}

async fn observed_scan(workspace: &Workspace, args: &crate::ScanArgs) -> Result<Box<Report>> {
    let owner = workspace.begin_provider_read(ProviderReadKind::Scan)?;
    let connections = workspace.connections();
    let selected = connections.select(&args.connection)?;
    let mut source = workspace.local_saved_report_for(&selected)?;
    let result = super::scan(workspace, &mut source, args, owner.operation()?).await;
    owner.finish_call(result).into_result()
}

#[tokio::test]
async fn attaching_a_local_original_never_scans_a_replacement_alias() {
    struct ReplaceAfterRead<'w> {
        workspace: &'w Workspace,
        reader: OutboxLocalCaptureReader,
    }
    impl LocalCaptureIdReader for ReplaceAfterRead<'_> {
        fn timeout(&self) -> std::time::Duration {
            self.reader.timeout()
        }
        fn analyze<'a>(&'a self, request: LocalCaptureByIdRequest<'a>) -> LocalCaptureIdTask<'a> {
            Box::pin(async move {
                let selected = self.reader.analyze(request).await?;
                self.workspace.connections().replace(NewConnection {
                    name: "local-evidence".into(),
                    input: "mssql://reader@replacement.example.test/orders".into(),
                    engine: Some(culprit_portable_roster::engine_ids::MSSQL),
                    auth: Some(AuthKind::PASSWORD),
                    ..Default::default()
                })?;
                Ok(selected)
            })
        }
    }

    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let starts = Arc::new(AtomicUsize::new(0));
    let (_home, workspace) = workspace(starts.clone(), None);
    let fixture = snapshot_on(&workspace, source, rows).await;
    let reader = ReplaceAfterRead {
        workspace: &workspace,
        reader: OutboxLocalCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap(),
    };
    let result = observed_captured_scan(
        &workspace,
        &args(&[]).unwrap(),
        &reader,
        clerk_original(&fixture.manifest.capture.observation_id),
        &CancellationToken::new(),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(starts.load(Ordering::SeqCst), 0);
    assert!(workspace.reports().history("local-evidence").unwrap().reports.is_empty());
}

#[tokio::test]
async fn a_renamed_saved_id_keeps_historical_access_but_requires_a_new_capture_for_scan() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let calls = Arc::new(AtomicUsize::new(0));
    let (_home, workspace) = workspace(calls.clone(), None);
    let fixture = snapshot_on(&workspace, source, rows).await;
    workspace.connections().rename("local-evidence", "renamed").unwrap();
    let mut renamed = args(&[]).unwrap();
    renamed.connection = "renamed".into();
    let reader = OutboxLocalCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let route = workspace.capture_local_scan("renamed", MEMORY_CLERKS_ATTACHMENT).unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let mut request = route.request(&fixture.manifest.capture.observation_id, guard.handle());
    request.generation = None;
    let historical = reader.analyze(request).await.unwrap();
    let LocalCapturedAnalysis::Snapshot(clerks) = historical.analysis() else { panic!("requested clerk original") };
    assert_eq!(clerks.original().read().origin.capture.capture, fixture.manifest.capture);
    let options = SnapshotOptions::default();
    let error = observe(&workspace, async |operation| route.attach(&options, None, historical, operation).await)
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));

    let result = observed_captured_scan(
        &workspace,
        &renamed,
        &reader,
        clerk_original(&fixture.manifest.capture.observation_id),
        &CancellationToken::new(),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(workspace.reports().history("renamed").unwrap().reports.is_empty());
}

#[tokio::test]
async fn a_local_original_cannot_be_attached_under_another_saved_id() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let starts = Arc::new(AtomicUsize::new(0));
    let pending = Arc::new(PendingScan::default());
    let (_home, workspace) = workspace(starts.clone(), Some(pending.clone()));
    let fixture = snapshot_on(&workspace, source, rows).await;
    workspace
        .connections()
        .add(NewConnection {
            name: "other".into(),
            input: "Server=fixture.invalid;Database=fixture".into(),
            engine: Some(culprit_portable_roster::engine_ids::MSSQL),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    let captured = original(&workspace, &fixture).await;
    let other = workspace.capture_local_scan("other", MEMORY_CLERKS_ATTACHMENT).unwrap();
    assert_ne!(other.saved_id(), captured.saved_id());
    let options = SnapshotOptions::default();
    let attached = observe(&workspace, async |operation| other.attach(&options, None, captured, operation).await);
    let error = tokio::select! {
        _ = pending.started.notified() => panic!("a foreign original reached a native scan"),
        result = tokio::time::timeout(std::time::Duration::from_secs(60), attached) => result.unwrap().unwrap_err(),
    };
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));
    assert_eq!(starts.load(Ordering::SeqCst), 0);
    assert_eq!(pending.factories.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_original_for_another_section_cannot_reach_the_same_saved_routes_scan() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let starts = Arc::new(AtomicUsize::new(0));
    let pending = Arc::new(PendingScan::default());
    let (_home, workspace) = workspace(starts.clone(), Some(pending.clone()));
    let fixture = snapshot_on(&workspace, source, rows).await;
    let captured = original(&workspace, &fixture).await;
    let route = workspace.capture_local_scan("local-evidence", ScanAttachment::SOURCE_OVERHEAD).unwrap();
    assert_eq!(route.saved_id(), captured.saved_id());
    let options = SnapshotOptions::default();
    let attached = observe(&workspace, async |operation| route.attach(&options, None, captured, operation).await);
    let error = tokio::select! {
        _ = pending.started.notified() => panic!("a different attachment reached the scan"),
        result = attached => result.unwrap_err(),
    };
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));
    assert_eq!(starts.load(Ordering::SeqCst), 0);
    assert_eq!(pending.factories.load(Ordering::SeqCst), 0);
}
