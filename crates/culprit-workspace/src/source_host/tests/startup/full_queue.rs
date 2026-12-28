//! A restart on a full queue: the collector must stay up, drain it through its own archive and collect again.

use super::collection::{ActivityService, LocalProfiles};
use super::*;
use culprit_admission::SourceGate;
use culprit_evidence::delivery::object_store::transport::{
    FileUpload, ObjectRead, ObjectReadTransport, ObjectTransport, ObjectWrite, WriteCondition,
};
use culprit_evidence::delivery::sign_in::SignIn;
use culprit_model::{Error, ErrorCode};
use culprit_native_collector::collector::analytical::test_support::{QualificationFixture, QualificationFixtureCase};
use culprit_native_collector::collector::capture::{self, SourceFactory};
use culprit_native_collector::collector::{
    delivery::recovery::RecoveryStore as _, outbox::CaptureLease, service::ArchiveOutage,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    ArchiveOutbox as _, CollectionStatus, HeldCaptures, OutboxCaptureState,
    connection_control::{AttemptPurpose, CollectorCaptureOutcome},
    source_observation::SourceObservation,
};
use std::sync::atomic::AtomicBool;

const WATCHDOG: Duration = Duration::from_secs(60);

/// Recovery metadata stays writable, so only the archive is held back. A silent archive answers nothing at all.
#[derive(Clone, Default)]
struct HeldUploads {
    blobs: Arc<MemoryBlobs>,
    released: Arc<AtomicBool>,
    silent: Arc<AtomicBool>,
    signed_out: Arc<AtomicBool>,
    refused: Arc<tokio::sync::Notify>,
}

impl HeldUploads {
    fn answer(&self) -> Result<()> {
        if self.signed_out.load(Ordering::SeqCst) {
            return Err(SignIn::Archive.failed(Error::new(ErrorCode::AuthFailed, "no token")));
        }
        if self.silent.load(Ordering::SeqCst) { Err(DeliveryProblem::Transport.error()) } else { Ok(()) }
    }
}

#[async_trait::async_trait]
impl ObjectReadTransport for HeldUploads {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        self.answer()?;
        self.blobs.get(key).await
    }
}

#[async_trait::async_trait]
impl ObjectTransport for HeldUploads {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        self.answer()?;
        self.blobs.put(key, bytes, condition).await
    }
    async fn put_file(&self, key: &str, upload: FileUpload) -> Result<ObjectWrite> {
        if !self.released.load(Ordering::SeqCst) {
            self.refused.notify_one();
            return Err(DeliveryProblem::Transport.error());
        }
        self.blobs.put_file(key, upload).await
    }
}

#[derive(Default)]
struct Progress {
    collected: AtomicUsize,
    full: std::sync::Mutex<Vec<OutboxProblem>>,
    notices: std::sync::Mutex<Vec<SourceNotice>>,
    unconfirmed: std::sync::Mutex<Vec<u32>>,
    /// Every change: whether databases are read without the archive, or none when it answers.
    archive: std::sync::Mutex<Vec<Option<bool>>>,
    sign_in: std::sync::Mutex<Option<String>>,
}

impl ServiceReporter for Progress {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        self.collected.fetch_add(usize::from(event.status == CollectionStatus::Complete), Ordering::SeqCst);
        Ok(())
    }
    fn outbox_full(&self, error: &culprit_model::Error, held: HeldCaptures) -> Result<()> {
        assert_eq!(held.unconfirmed, 0, "the archive can free this whole queue");
        let Some(culprit_model::ErrorDetail::Outbox(problem)) = error.detail else {
            panic!("not a full queue: {error:?}")
        };
        self.full.lock().unwrap().push(problem);
        Ok(())
    }
    fn outbox_unconfirmed(&self, captures: u32) -> Result<()> {
        self.unconfirmed.lock().unwrap().push(captures);
        Ok(())
    }
    fn archive(&self, outage: Option<ArchiveOutage>) -> Result<()> {
        self.archive.lock().unwrap().push(outage.as_ref().map(|outage| outage.awaited.is_none()));
        if let Some(reason) = outage.and_then(|outage| outage.sign_in) {
            *self.sign_in.lock().unwrap() = Some(reason);
        }
        Ok(())
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        self.notices.lock().unwrap().push(notice.clone());
        Ok(())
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

/// Refused before it started, so its control record is all there is to archive. Delivery writes that when it looks for work.
pub(super) async fn refused_read(outbox: &mut Outbox, connection: &str) {
    let mut request = activity();
    (request.budget.page_bytes, request.budget.total_bytes) = (1024, 1024);
    let mut lease = outbox.reserve_connection(connection, &request, &"a".repeat(64), engine_ids::MSSQL).await.unwrap();
    let refused = read(&DeniedSource, request, &mut lease).await;
    assert_eq!(refused.unwrap_err().code, ErrorCode::PermissionDenied);
    lease.finish_observed(CollectorCaptureOutcome::Failed { code: ErrorCode::PermissionDenied }, 1.0).await.unwrap();
}

/// Leaves a diagnosis to do.
pub(super) async fn complete_read(
    outbox: &mut Outbox,
    connection: &str,
    source: &impl SourceFactory<BuiltinCaptureFiles>,
    request: CollectionRequest,
) -> culprit_model::CaptureIdentity {
    let mut lease = outbox.reserve(connection, &request).await.unwrap();
    assert_eq!(read(source, request, &mut lease).await.unwrap().status, CollectionStatus::Complete);
    let identity = lease.identity().clone();
    lease.finish().await.unwrap();
    identity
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
    /// Startup finds nothing to do. The first activity sample is what no longer fits.
    WhileRunning,
    /// Every slot but two holds a sample that still waits for its diagnosis.
    Undiagnosed,
}
const UNDIAGNOSED: i64 = 6;

/// The same sample as if it had been taken this many minutes later.
fn sampled_later(source: &QualificationFixture, minutes: i64) -> QualificationFixture {
    let mut later = source.clone();
    let SourceObservation::Activity { snapshot, .. } = &mut later.source.observation else { panic!("no activity") };
    for at in [&mut snapshot.observed_from, &mut snapshot.at, &mut snapshot.observed_until] {
        let shifted = chrono::DateTime::parse_from_rfc3339(at).unwrap() + chrono::TimeDelta::minutes(minutes);
        *at = shifted.to_rfc3339();
    }
    later
}

pub(super) fn undiagnosed(state: &Path) -> i64 {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
    let journal = rusqlite::Connection::open_with_flags(state.join("outbox/journal.sqlite3"), flags).unwrap();
    let waiting = "SELECT count(*) FROM diagnostic_inputs WHERE acknowledged=0";
    journal.query_row(waiting, [], |row| row.get(0)).unwrap()
}

/// Leave only archive work, and take the last free slot or byte. No read would start with so little room, so the
/// configuration lowers the limits to what the queue holds before the next start. That is never less than a poll needs
/// beside a damaged capture: five slots and 191 MiB.
async fn fill(
    config: &mut CollectorConfig,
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
        complete_read(&mut outbox, "fixture", source, source.request()).await;
    }
    if fills == Fills::Undiagnosed {
        for minutes in 0..UNDIAGNOSED {
            complete_read(&mut outbox, "fixture", &sampled_later(source, minutes), source.request()).await;
        }
    } else {
        for _ in 0..5 {
            refused_read(&mut outbox, "fixture").await;
            outbox.delivery().next_archive(1).await.unwrap();
        }
    }
    let held = outbox.status(10, None).await.unwrap();
    drop(outbox);
    match limit {
        Limit::Captures if fills == Fills::Undiagnosed => config.limits.max_captures = held.captures + 2,
        Limit::Captures => config.limits.max_captures = held.captures,
        Limit::Bytes => {
            config.limits.max_bytes = 192 * 1024 * 1024;
            leave_a_kilobyte(config, held.charged_bytes);
        }
    }
}

/// One refused read stands in for a large sample. The archive frees whatever this capture was charged.
pub(super) fn leave_a_kilobyte(config: &CollectorConfig, charged: u64) {
    let journal = rusqlite::Connection::open(config.state.join("outbox/journal.sqlite3")).unwrap();
    let changed = journal.execute(
        "UPDATE captures SET charged_bytes=charged_bytes+?1 WHERE sequence=
         (SELECT max(sequence) FROM captures WHERE collection LIKE '%collector-connections%')",
        [(config.limits.max_bytes - charged - 1024) as i64],
    );
    assert_eq!(changed.unwrap(), 1);
}

/// The archive is held back until the operator was told which limit is reached. From then on nothing may need help.
async fn survives_a_full_queue(limit: Limit, fills: Fills) {
    let root = tempfile::tempdir().unwrap();
    let mut config = external_config(root.path());
    config.health_listen.set_port(0);
    let uploads = HeldUploads::default();
    let mut service = ActivityService::new();
    let before = service.fixture.clone();
    service.fixture = sampled_later(&before, UNDIAGNOSED);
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
    fill(&mut config, &local, &before, limit, fills).await;

    let (progress, cancellation) = (Progress::default(), CancellationToken::new());
    let run = runtime.run(&config, SourceMode::Collect, &cancellation, None, &progress);
    let recovery = &local.recovery;
    let drained = async {
        uploads.refused.notified().await;
        until(|| async { !progress.full.lock().unwrap().is_empty() }).await;
        if fills == Fills::Undiagnosed {
            assert!(undiagnosed(&config.state) >= UNDIAGNOSED - 1, "there is room for one diagnosis at most");
            assert_eq!(progress.collected.load(Ordering::SeqCst), 0);
        }
        uploads.released.store(true, Ordering::SeqCst);
        until(|| async {
            progress.collected.load(Ordering::SeqCst) > 0
                && undiagnosed(&config.state) == 0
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
    assert!(progress.notices.lock().unwrap().is_empty(), "a full queue is not a fenced source");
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
async fn a_read_that_finds_no_capture_slot_resumes_when_the_archive_frees_one() {
    survives_a_full_queue(Limit::Captures, Fills::WhileRunning).await;
}

#[tokio::test]
async fn a_read_that_finds_no_free_bytes_resumes_when_the_archive_frees_them() {
    survives_a_full_queue(Limit::Bytes, Fills::WhileRunning).await;
}

/// Only a diagnosis lets a sample leave, and only an analysis lets that diagnosis leave. A read that took one of the
/// last two slots would leave the queue full for good.
#[tokio::test]
async fn a_queue_full_of_undiagnosed_samples_starts_no_read_and_empties_itself() {
    survives_a_full_queue(Limit::Captures, Fills::Undiagnosed).await;
}

/// Another collector could hold the lease, so no database is read. The process stays, because one that ended would
/// come back later after every try.
#[tokio::test]
async fn a_start_without_an_archive_reads_nothing_and_goes_on_when_it_answers() {
    start_without_archive(|archive| &archive.silent, None).await;
}

/// The archive is there, but the identity service gives nobody a token for it.
#[tokio::test]
async fn a_start_without_a_sign_in_reads_nothing_and_goes_on_when_it_works() {
    start_without_archive(|archive| &archive.signed_out, Some("no token")).await;
}

async fn start_without_archive(fault: impl Fn(&HeldUploads) -> &AtomicBool, sign_in: Option<&str>) {
    let root = tempfile::tempdir().unwrap();
    let mut config = external_config(root.path());
    config.health_listen.set_port(0);
    let (archive, service) = (HeldUploads::default(), ActivityService::new());
    archive.released.store(true, Ordering::SeqCst);
    let runtime = CollectorRuntime::empty(Arc::new(culprit_portable_roster::builtin_roster()))
        .with_recovery_provider(Arc::new(ExternalRecovery::new(archive.clone())))
        .unwrap()
        .with_provider(engine_ids::MSSQL, super::super::monitoring::activity_registration(&service.fixture))
        .unwrap()
        .with_credentials(Arc::new(LocalProfiles::default()))
        .unwrap();
    runtime.initialize(&config).await.unwrap();
    fault(&archive).store(true, Ordering::SeqCst);

    let (progress, cancellation) = (Progress::default(), CancellationToken::new());
    let finite = runtime.run(&config, SourceMode::Collect, &cancellation, Some(1), &progress).await;
    let problem = if sign_in.is_some() { DeliveryProblem::ArchiveSignIn } else { DeliveryProblem::Transport };
    assert_eq!(finite.unwrap_err().detail, problem.error().detail);

    let (progress, cancellation) = (Progress::default(), CancellationToken::new());
    let run = runtime.run(&config, SourceMode::Collect, &cancellation, None, &progress);
    let collected = async {
        until(|| async { *progress.archive.lock().unwrap() == [Some(false)] }).await;
        assert_eq!(service.fixture.opens(), 0);
        assert_eq!(progress.sign_in.lock().unwrap().as_deref(), sign_in);
        fault(&archive).store(false, Ordering::SeqCst);
        until(|| async { progress.collected.load(Ordering::SeqCst) > 0 }).await;
        cancellation.cancel();
    };
    let (ended, collected) = tokio::join!(run, tokio::time::timeout(WATCHDOG, collected));
    collected.expect("the collector goes on when the archive answers");
    ended.unwrap();
    assert_eq!(*progress.archive.lock().unwrap(), [Some(false), None]);
}

/// Reads that failed after they had reached the database. Before a record carried them out, each kept its slot.
#[tokio::test]
async fn a_queue_of_failed_reads_empties_itself_and_names_the_one_that_needs_an_operator() {
    let root = tempfile::tempdir().unwrap();
    let mut config = external_config(root.path());
    config.health_listen.set_port(0);
    config.limits = OutboxLimits { max_captures: 10, ..OutboxLimits::default() };
    let (uploads, service) = (HeldUploads::default(), ActivityService::new());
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
    let (owner, _) = local.recovery.root().await.unwrap();
    let unconfirmed = {
        let mut outbox = create_outbox(&config, &local.host, &owner.store_id);
        outbox.recover().await.unwrap();
        let fence = local.recovery.acquire().await.unwrap();
        outbox.begin_remote_epoch(&fence, owner.high_sequence).await.unwrap();
        let saved = local.host.store.get("fixture").unwrap();
        let route = CaptureRoute { id: &saved.id, generation: &saved.generation };
        for _ in 0..3 {
            failed_read(&mut outbox, &service.fixture, QualificationFixtureCase::Cancelled, route).await;
        }
        let unconfirmed =
            failed_read(&mut outbox, &service.fixture, QualificationFixtureCase::Unconfirmed, route).await;
        let status = outbox.status(10, None).await.unwrap();
        assert_eq!(status.captures + status.connection_controls_pending, 8, "a fifth read would have no room");
        unconfirmed
    };

    let (progress, cancellation) = (Progress::default(), CancellationToken::new());
    let run = runtime.run(&config, SourceMode::Collect, &cancellation, None, &progress);
    let path = config.state.join("outbox");
    let drained = async {
        for _ in 0..2 {
            uploads.refused.notified().await;
            let held = Outbox::inspect(&path, 10, None).await.unwrap().entries;
            let failed = held.iter().filter(|entry| entry.state == OutboxCaptureState::Incomplete);
            assert_eq!(failed.count(), 4, "nothing may leave before the archive has it");
        }
        uploads.released.store(true, Ordering::SeqCst);
        until(|| async {
            let status = Outbox::inspect(&path, 10, None).await;
            status.is_ok_and(|status| status.captures == 1 && status.connection_controls_pending == 0)
        })
        .await;
    };
    tokio::pin!(run);
    tokio::select! {
        biased;
        result = &mut run => panic!("the collector stopped: {result:?}"),
        outcome = tokio::time::timeout(WATCHDOG, drained) => outcome.expect("the failed reads never left"),
    }
    cancellation.cancel();
    _ = run.await;
    assert_eq!(progress.collected.load(Ordering::SeqCst), 0);
    assert!(!progress.notices.lock().unwrap().is_empty(), "the operator must learn why nothing is collected");
    assert_eq!(*progress.unconfirmed.lock().unwrap(), [1]);

    let mut outbox = Outbox::open(local.host.capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    let status = outbox.status(10, None).await.unwrap();
    assert_eq!((status.unconfirmed_sources, &status.entries[0].capture), (1, &unconfirmed));
    drop(outbox);
    local.host.acknowledge_collection_quiescence(&unconfirmed.observation_id).await.unwrap();

    let (progress, cancellation) = (Progress::default(), CancellationToken::new());
    let run = runtime.run(&config, SourceMode::Collect, &cancellation, None, &progress);
    tokio::pin!(run);
    tokio::select! {
        biased;
        result = &mut run => panic!("the collector stopped: {result:?}"),
        outcome = tokio::time::timeout(WATCHDOG, until(|| async { progress.collected.load(Ordering::SeqCst) > 0 })) => {
            outcome.expect("collection must resume after the operator's answer");
        }
    }
    cancellation.cancel();
    run.await.unwrap();
    assert!(progress.notices.lock().unwrap().is_empty());
}

async fn failed_read(
    outbox: &mut Outbox,
    source: &QualificationFixture,
    case: QualificationFixtureCase,
    route: CaptureRoute<'_>,
) -> culprit_model::CaptureIdentity {
    let mut source = source.clone();
    source.case = case;
    let request = source.request();
    let (revision, engine) = ("a".repeat(64), engine_ids::MSSQL);
    let reserved =
        outbox.reserve_saved_connection("fixture", &request, route, &revision, engine, AttemptPurpose::Baseline);
    let mut lease = reserved.await.unwrap();
    let identity = lease.identity().clone();
    let outcome = match read(&source, request, &mut lease).await {
        Ok(manifest) => {
            assert_ne!(manifest.status, CollectionStatus::Complete);
            CollectorCaptureOutcome::Returned
        }
        Err(error) => CollectorCaptureOutcome::Failed { code: error.code },
    };
    lease.finish_observed(outcome, 1.0).await.unwrap();
    identity
}
