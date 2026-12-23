//! A restart on a full queue: the collector must stay up, drain it through its own archive and collect again.

use super::collection::{ActivityService, LocalProfiles};
use super::*;
use culprit_admission::SourceGate;
use culprit_evidence::delivery::object_store::transport::{
    ObjectRead, ObjectReadTransport, ObjectTransport, ObjectWrite, WriteCondition,
};
use culprit_model::ErrorCode;
use culprit_native_collector::collector::analytical::test_support::QualificationFixture;
use culprit_native_collector::collector::capture::{self, SourceFactory};
use culprit_native_collector::collector::{delivery::recovery::RecoveryStore as _, outbox::CaptureLease};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{ArchiveOutbox as _, CollectionStatus, connection_control::CollectorCaptureOutcome};
use std::sync::atomic::AtomicBool;

const WATCHDOG: Duration = Duration::from_secs(60);

/// Recovery metadata stays writable, so only the archive is held back.
#[derive(Clone, Default)]
struct HeldUploads {
    blobs: Arc<MemoryBlobs>,
    released: Arc<AtomicBool>,
    refused: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl ObjectReadTransport for HeldUploads {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        self.blobs.get(key).await
    }
}

#[async_trait::async_trait]
impl ObjectTransport for HeldUploads {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        self.blobs.put(key, bytes, condition).await
    }
    async fn put_file(&self, key: &str, path: &Path, bytes: u64) -> Result<ObjectWrite> {
        if !self.released.load(Ordering::SeqCst) {
            self.refused.notify_one();
            return Err(DeliveryProblem::Transport.error());
        }
        self.blobs.put_file(key, path, bytes).await
    }
}

#[derive(Default)]
struct Progress {
    collected: AtomicUsize,
    full: std::sync::Mutex<Vec<OutboxProblem>>,
}

impl ServiceReporter for Progress {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        self.collected.fetch_add(usize::from(event.status == CollectionStatus::Complete), Ordering::SeqCst);
        Ok(())
    }
    fn outbox_full(&self, error: &culprit_model::Error) -> Result<()> {
        let Some(culprit_model::ErrorDetail::Outbox(problem)) = error.detail else {
            panic!("not a full queue: {error:?}")
        };
        self.full.lock().unwrap().push(problem);
        Ok(())
    }
    fn source_paused(&self, _: &culprit_model::Error) -> Result<()> {
        panic!("a full queue is not a fenced source")
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        Ok(())
    }
}

struct DeniedSource;

#[async_trait::async_trait]
impl SourceFactory<BuiltinCaptureFiles> for DeniedSource {
    fn capture_admission(&self) -> Arc<dyn capture::CaptureAdmission<BuiltinCaptureFiles>> {
        crate::capture_fixture_roster()
    }
    async fn open(&self, _: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "refused by the fixture"))
    }
}

/// Refused before it started, so its control record is all there is to archive.
async fn refused_read(outbox: &mut Outbox) {
    let mut request = activity();
    (request.budget.page_bytes, request.budget.total_bytes) = (1024, 1024);
    let mut lease = outbox.reserve_connection("fixture", &request, &"a".repeat(64), engine_ids::MSSQL).await.unwrap();
    let refused = read(&DeniedSource, request, &mut lease).await;
    assert_eq!(refused.unwrap_err().code, ErrorCode::PermissionDenied);
    lease.finish_observed(CollectorCaptureOutcome::Failed { code: ErrorCode::PermissionDenied }, 1.0).await.unwrap();
    outbox.delivery().next_archive().await.unwrap();
}

/// Leaves a diagnosis to do.
async fn complete_read(
    outbox: &mut Outbox,
    source: &impl SourceFactory<BuiltinCaptureFiles>,
    request: CollectionRequest,
) {
    let mut lease = outbox.reserve("fixture", &request).await.unwrap();
    assert_eq!(read(source, request, &mut lease).await.unwrap().status, CollectionStatus::Complete);
    lease.finish().await.unwrap();
}

async fn read(
    source: &impl SourceFactory<BuiltinCaptureFiles>,
    request: CollectionRequest,
    lease: &mut CaptureLease<'_>,
) -> Result<CollectionManifest> {
    let (directory, identity) = (lease.directory().to_owned(), lease.identity().clone());
    let gate = SourceGate::default();
    capture::collect(&gate, source, request, &directory, identity, &CancellationToken::new(), Some(lease)).await
}

#[derive(Clone, Copy, Debug)]
enum Limit {
    Captures,
    Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fills {
    /// Startup finds a diagnosis that no longer fits.
    BeforeStart,
    /// Startup finds nothing to do. The first activity sample, or its diagnosis, is what no longer fits.
    WhileRunning,
}

/// Archive work in every slot or byte that the case needs taken.
async fn fill(
    config: &CollectorConfig,
    local: &OpenAdapters<Workspace>,
    source: &QualificationFixture,
    limit: Limit,
    fills: Fills,
) {
    let (owner, _) = local.recovery.root().await.unwrap();
    let mut outbox = create_outbox(config, &local.host, &owner.store_id);
    outbox.recover().await.unwrap();
    let fence = local.recovery.acquire().await.unwrap();
    outbox.begin_remote_epoch(&fence, owner.high_sequence).await.unwrap();
    if fills == Fills::BeforeStart {
        complete_read(&mut outbox, source, source.request()).await;
    }
    refused_read(&mut outbox).await;
    match limit {
        Limit::Captures => refused_read(&mut outbox).await,
        Limit::Bytes => {
            let free = config.limits.max_bytes - outbox.status(10, None).await.unwrap().charged_bytes;
            drop(outbox);
            // Stands in for a large sample; the archive frees whatever this capture was charged.
            let journal = rusqlite::Connection::open(config.state.join("outbox/journal.sqlite3")).unwrap();
            let changed = journal.execute(
                "UPDATE captures SET charged_bytes=charged_bytes+?1 WHERE collection LIKE '%collector-connections%'",
                [(free - 1024) as i64],
            );
            assert_eq!(changed.unwrap(), 1);
        }
    }
}

/// The archive is held back until the operator was told which limit is reached. From then on nothing may need help.
async fn survives_a_full_queue(limit: Limit, fills: Fills) {
    let root = tempfile::tempdir().unwrap();
    let mut config = external_config(root.path());
    config.health_listen.set_port(0);
    config.limits = match (limit, fills) {
        (Limit::Captures, Fills::BeforeStart) => OutboxLimits { max_captures: 5, ..OutboxLimits::default() },
        (Limit::Captures, Fills::WhileRunning) => OutboxLimits { max_captures: 6, ..OutboxLimits::default() },
        (Limit::Bytes, _) => OutboxLimits { max_bytes: 96 * 1024 * 1024, ..OutboxLimits::default() },
    };
    let uploads = HeldUploads::default();
    let service = ActivityService::new();
    let runtime = CollectorRuntime::empty(Arc::new(culprit_portable_roster::builtin_roster()))
        .with_recovery_provider(Arc::new(ExternalRecovery::new(uploads.clone())))
        .unwrap()
        .with_provider(engine_ids::MSSQL, super::super::monitoring::activity_registration(&service.fixture))
        .unwrap()
        .with_credentials(Arc::new(LocalProfiles::default()))
        .unwrap();
    let local = ConfiguredAdapters::new(&config, SourceMode::DeliveryOnly, &runtime)
        .unwrap()
        .open(RecoveryStart::Initialize)
        .await
        .unwrap();
    fill(&config, &local, &service.fixture, limit, fills).await;

    let (progress, cancellation) = (Progress::default(), CancellationToken::new());
    let run = runtime.run(&config, SourceMode::Collect, &cancellation, None, &progress);
    let recovery = &local.recovery;
    let drained = async {
        uploads.refused.notified().await;
        until(|| async { !progress.full.lock().unwrap().is_empty() }).await;
        uploads.released.store(true, Ordering::SeqCst);
        until(|| async {
            progress.collected.load(Ordering::SeqCst) > 0
                && !recovery.diagnostic_heads(None, 10).await.unwrap().heads.is_empty()
        })
        .await;
    };
    tokio::pin!(run);
    tokio::select! {
        biased;
        result = &mut run => panic!("{limit:?}, {fills:?}: the collector stopped on a full queue: {result:?}"),
        outcome = tokio::time::timeout(WATCHDOG, drained) => {
            outcome.unwrap_or_else(|_| panic!("{limit:?}, {fills:?}: the queue never drained"));
        }
    }
    cancellation.cancel();
    run.await.unwrap();
    let expected = match limit {
        Limit::Captures => OutboxProblem::CapturesFull,
        Limit::Bytes => OutboxProblem::BytesFull,
    };
    let told = progress.full.lock().unwrap();
    assert!(told.iter().all(|problem| *problem == expected), "{limit:?}, {fills:?}: {told:?}");
}

async fn until<T: Future<Output = bool>>(ready: impl Fn() -> T) {
    while !ready().await {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_restart_drains_a_queue_without_a_free_capture_slot() {
    survives_a_full_queue(Limit::Captures, Fills::BeforeStart).await;
}

#[tokio::test]
async fn a_restart_drains_a_queue_without_free_bytes() {
    survives_a_full_queue(Limit::Bytes, Fills::BeforeStart).await;
}

#[tokio::test]
async fn a_diagnosis_that_finds_no_capture_slot_waits_for_the_archive() {
    survives_a_full_queue(Limit::Captures, Fills::WhileRunning).await;
}

#[tokio::test]
async fn a_read_that_finds_no_free_bytes_resumes_when_the_archive_frees_them() {
    survives_a_full_queue(Limit::Bytes, Fills::WhileRunning).await;
}
