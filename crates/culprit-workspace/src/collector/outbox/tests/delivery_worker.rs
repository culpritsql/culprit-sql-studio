use super::*;
use crate::collector::delivery::driver::DeliveryPolicy;
use crate::collector::delivery::file_sink::FileTelemetrySink;
use crate::collector::delivery::file_store::FileRecoveryStore;
use crate::collector::delivery::journal::DeliveryJournal;
use crate::collector::delivery::recovery::*;
use crate::collector::delivery::sink::*;
use crate::collector::delivery::worker::DeliveryJournals;
use crate::collector::delivery::worker::DeliveryWorker;
use async_trait::async_trait;
use culprit_core::evidence::CommittedRange;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::receipts::ReceiptPage;
use culprit_model::error::{FailureClass, IoFailure, StorageCode, local_operation_error_detail};
use culprit_model::{
    error_detail::{DeliveryProblem, OutboxProblem},
    plan::digest,
};
use culprit_protocol::{DeliveryBacklog, DeliveryEntry, FleetCollectionEvent, OutboxLimits, batch_id};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

struct OfflineSink {
    available: AtomicBool,
    inner: FileTelemetrySink<NativeRange>,
}
struct SlowReadback {
    inner: FileTelemetrySink<NativeRange>,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    pending: AtomicUsize,
}
struct ReadbackInFlight<'a>(&'a AtomicUsize);
impl Drop for ReadbackInFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
#[async_trait]
impl TelemetrySink<NativeRange> for SlowReadback {
    async fn validate_contract(&self, contract: &Contract) -> Result<()> {
        self.inner.validate_contract(contract).await
    }
    async fn dispatch(&self, range: &CommittedRange, attempt: &DeliveryAttempt, batch_id: &str) -> Result<Submission> {
        self.inner.dispatch(range, attempt, batch_id).await
    }
    async fn receipts(&self, range: &CommittedRange, cursor: Option<&str>, page_rows: u32) -> Result<ReceiptPage> {
        self.pending.fetch_add(1, Ordering::SeqCst);
        let _in_flight = ReadbackInFlight(&self.pending);
        self.entered.notify_one();
        self.release.notified().await;
        self.inner.receipts(range, cursor, page_rows).await
    }
    async fn publish(&self, range: &VerifiedRange<NativeRange>, attempt: &DeliveryAttempt) -> Result<Publication> {
        self.inner.publish(range, attempt).await
    }
    async fn publication_visible(&self, publication: &Publication, range: &CommittedRange) -> Result<bool> {
        self.inner.publication_visible(publication, range).await
    }
}
struct Quiet;
impl crate::collector::service::ServiceReporter for Quiet {
    fn collection(&self, _: &FleetCollectionEvent) -> Result<()> {
        unreachable!()
    }
    fn source_paused(&self, _: &culprit_model::Error) -> Result<()> {
        unreachable!()
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        Ok(())
    }
}

enum WorkerFault {
    CorruptAnalyticalManifest,
    MissingArchiveCapture,
}

async fn run_worker_with_fault(fault: WorkerFault) -> (culprit_model::Error, Vec<(bool, culprit_model::Error)>) {
    use culprit_read::cancellation::CollectionCancellation;
    use std::{fs, sync::Mutex, time::Duration};

    let root = tempfile::tempdir().unwrap();
    let contract = Contract::new("pipeline".into(), "shard-0".into(), "file:test".into(), digest(b"schema")).unwrap();
    let store = Arc::new(FileRecoveryStore::create(&root.path().join("recovery"), contract.clone()).unwrap());
    let owner = store.acquire().await.unwrap();
    let outbox_path = root.path().join("private-worker-artifact-canary");
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &outbox_path,
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    outbox.begin_remote_epoch(owner.fence(), 0).await.unwrap();
    let manifest = complete(&mut outbox).await;
    let observation = &manifest.capture.observation_id;
    let analytical_path = root.path().join("analytical");
    let mut analytical = DeliveryJournal::create(&analytical_path, contract.clone()).unwrap();
    match fault {
        WorkerFault::CorruptAnalyticalManifest => {
            let prepared = outbox.delivery().prepare(observation, contract.clone(), vec![]).await.unwrap();
            analytical.register(&prepared).await.unwrap();
            drop(analytical);
            let db = analytical_path.join("delivery.sqlite3");
            let connection = rusqlite::Connection::open(&db).unwrap();
            let page: u32 = connection
                .query_row("SELECT rootpage FROM sqlite_schema WHERE name='delivery_manifests'", [], |row| row.get(0))
                .unwrap();
            let page_size: u32 = connection.pragma_query_value(None, "page_size", |row| row.get(0)).unwrap();
            connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
            drop(connection);
            let mut bytes = fs::read(&db).unwrap();
            bytes[((page - 1) * page_size) as usize] = 0;
            fs::write(&db, bytes).unwrap();
            analytical = DeliveryJournal::open(&analytical_path, contract.clone()).unwrap();
        }
        WorkerFault::MissingArchiveCapture => {
            fs::remove_dir_all(outbox_path.join("captures").join(observation)).unwrap();
        }
    }

    let sink = FileTelemetrySink::create(&root.path().join("warehouse"), contract.clone(), store.clone()).unwrap();
    let mut archive = DeliveryJournal::create(&root.path().join("archive"), contract.clone()).unwrap();
    let mut worker = DeliveryWorker::new(
        outbox.delivery(),
        DeliveryJournals { archive: &mut archive, analytical: &mut analytical },
        store.as_ref(),
        &sink,
        owner.fence().clone(),
        contract,
        DeliveryPolicy::default(),
    )
    .unwrap();
    let errors = Mutex::new(Vec::new());
    let report = |previous: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
        if let Err(error) = result {
            assert!(local_operation_error_detail(&error).is_none());
            errors.lock().unwrap().push((previous.is_some(), error));
        }
        Ok(())
    };
    let cancellation = CollectionCancellation::default();
    let error = tokio::time::timeout(Duration::from_secs(60), worker.run(&cancellation, &report))
        .await
        .expect("worker exits on a fatal storage failure")
        .unwrap_err();
    assert!(local_operation_error_detail(&error).is_none());
    (error, errors.into_inner().unwrap())
}

#[tokio::test]
async fn an_early_analytical_journal_error_is_clean_at_the_range_reporter_and_worker_exit() {
    let (error, reports) = run_worker_with_fault(WorkerFault::CorruptAnalyticalManifest).await;
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Storage)));
    let Some(FailureClass::Io { kind: IoFailure::Corrupt, code: Some(code) }) = error.diagnostic().unwrap().class
    else {
        panic!("expected a corruption failure with a storage code");
    };
    assert_eq!((code.namespace(), code.number()), ("sqlite", rusqlite::ffi::SQLITE_CORRUPT));
    let (_, range_error) = reports.iter().find(|(range, _)| *range).expect("range-specific journal error");
    assert_eq!(range_error.detail, error.detail);
    assert_eq!(range_error.diagnostic(), error.diagnostic());
}

#[tokio::test]
async fn a_removed_archive_artifact_keeps_its_os_code_after_the_worker_reports_and_exits() {
    let (error, reports) = run_worker_with_fault(WorkerFault::MissingArchiveCapture).await;
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::Integrity)));
    assert!(matches!(
        error.diagnostic().unwrap().class,
        Some(FailureClass::Io { kind: IoFailure::NotFound, code: Some(StorageCode::Os(code)) }) if code > 0
    ));
    let (_, reported) = reports.iter().find(|(range, _)| !*range).expect("worker-wide archive error");
    assert_eq!(reported.detail, error.detail);
    assert_eq!(reported.diagnostic(), error.diagnostic());
}

#[tokio::test]
async fn a_stalled_analytical_readback_does_not_block_new_native_archive_commits() {
    use crate::collector::service::run_delivery;
    use culprit_read::cancellation::CollectionCancellation;
    use std::time::Duration;
    // This proves ownership independence, not a five-second filesystem throughput budget on every runner.
    const PROGRESS_WATCHDOG: Duration = Duration::from_secs(60);
    let root = tempfile::tempdir().unwrap();
    let contract = Contract::new("pipeline".into(), "shard-0".into(), "file:test".into(), digest(b"schema")).unwrap();
    let store = Arc::new(FileRecoveryStore::create(&root.path().join("recovery"), contract.clone()).unwrap());
    let owner = store.acquire().await.unwrap();
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    outbox.begin_remote_epoch(owner.fence(), 0).await.unwrap();
    complete(&mut outbox).await;
    let sink = SlowReadback {
        inner: FileTelemetrySink::create(&root.path().join("warehouse"), contract.clone(), store.clone()).unwrap(),
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        pending: AtomicUsize::new(0),
    };
    let mut journal = DeliveryJournal::create(&root.path().join("delivery"), contract.clone()).unwrap();
    let mut archive = DeliveryJournal::create(&root.path().join("archive"), contract.clone()).unwrap();
    let mut worker = DeliveryWorker::new(
        outbox.delivery(),
        DeliveryJournals { archive: &mut archive, analytical: &mut journal },
        &*store,
        &sink,
        owner.fence().clone(),
        contract.clone(),
        DeliveryPolicy { visibility_delay_ms: 1, request_timeout_ms: 300_000, ..Default::default() },
    )
    .unwrap();
    let cancellation = CollectionCancellation::default();
    let running = run_delivery(&mut worker, &cancellation, &Quiet);
    tokio::pin!(running);
    tokio::select! {
        result=&mut running=>panic!("delivery ended before the stalled query: {result:?}"),
        result=tokio::time::timeout(PROGRESS_WATCHDOG,sink.entered.notified())=>result.unwrap(),
    }
    let second = complete(&mut outbox).await;
    let prepared = outbox.delivery().prepare(&second.capture.observation_id, contract, vec![]).await.unwrap();
    let range_id = prepared.manifest().range_id.clone();
    let probe = async {
        loop {
            match store.load(&range_id).await {
                Ok(manifest) => return manifest == *prepared.manifest(),
                Err(error) if error.detail == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::NotReady)) => {
                }
                Err(error) => panic!("unexpected native recovery error: {error:?}"),
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let archived = tokio::select! {
        result=&mut running=>panic!("delivery ended while a destination query was stalled: {result:?}"),
        result=tokio::time::timeout(PROGRESS_WATCHDOG,probe)=>result.unwrap_or(false),
    };
    let still_blocked = sink.pending.load(Ordering::SeqCst) == 1;
    cancellation.cancel();
    sink.release.notify_waiters();
    tokio::time::timeout(PROGRESS_WATCHDOG, running).await.unwrap().unwrap();
    assert!(archived, "a stalled destination query must not hold the owner that commits new native captures");
    assert!(still_blocked, "native archival must complete while the same destination readback is still pending");
}
#[async_trait]
impl TelemetrySink<NativeRange> for OfflineSink {
    async fn validate_contract(&self, contract: &Contract) -> Result<()> {
        if !self.available.load(Ordering::Acquire) {
            return Err(DeliveryProblem::Transport.error());
        }
        self.inner.validate_contract(contract).await
    }
    async fn dispatch(&self, range: &CommittedRange, attempt: &DeliveryAttempt, batch_id: &str) -> Result<Submission> {
        self.inner.dispatch(range, attempt, batch_id).await
    }
    async fn receipts(&self, range: &CommittedRange, cursor: Option<&str>, rows: u32) -> Result<ReceiptPage> {
        self.inner.receipts(range, cursor, rows).await
    }
    async fn publish(&self, range: &VerifiedRange<NativeRange>, attempt: &DeliveryAttempt) -> Result<Publication> {
        self.inner.publish(range, attempt).await
    }
    async fn publication_visible(&self, publication: &Publication, range: &CommittedRange) -> Result<bool> {
        self.inner.publication_visible(publication, range).await
    }
}

#[tokio::test]
async fn destination_outage_does_not_prevent_remote_commit_eviction_or_more_source_capture() {
    let root = tempfile::TempDir::new().unwrap();
    let contract = Contract::new("pipeline".into(), "shard-0".into(), "file:test".into(), digest(b"schema")).unwrap();
    let store = Arc::new(FileRecoveryStore::create(&root.path().join("recovery"), contract.clone()).unwrap());
    let owner = store.acquire().await.unwrap();
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        OutboxLimits { max_captures: 1, ..Default::default() },
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    outbox.begin_remote_epoch(owner.fence(), 0).await.unwrap();
    let first = complete(&mut outbox).await;
    let first_id = digest(&serde_json::to_vec(&(&contract, &first.capture)).unwrap());
    let sink = OfflineSink {
        available: AtomicBool::new(false),
        inner: FileTelemetrySink::create(&root.path().join("warehouse"), contract.clone(), store.clone()).unwrap(),
    };
    let mut journal = DeliveryJournal::create(&root.path().join("delivery"), contract.clone()).unwrap();
    let mut archive = DeliveryJournal::create(&root.path().join("archive"), contract.clone()).unwrap();
    let health = journal.health_reader();
    let policy = DeliveryPolicy { visibility_delay_ms: 1, retry_delay_ms: 1, ..Default::default() };
    let mut worker = DeliveryWorker::new(
        outbox.delivery(),
        DeliveryJournals { archive: &mut archive, analytical: &mut journal },
        &*store,
        &sink,
        owner.fence().clone(),
        contract,
        policy,
    )
    .unwrap();
    let mut now = 0;
    for _ in 0..12 {
        worker
            .work_once(now, &culprit_read::cancellation::CollectionCancellation::default(), |_, result| {
                if let Err(error) = result {
                    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Transport)));
                }
                Ok(())
            })
            .await
            .unwrap();
        now += 1;
        if outbox.status(50, None).await.unwrap().captures == 0 {
            break;
        }
    }
    assert_eq!(outbox.status(50, None).await.unwrap().captures, 0);
    let backlog = health.backlog().await.unwrap();
    assert_eq!(backlog.pending, 1);
    assert_eq!(
        backlog.oldest_pending_collection_ms,
        Some(chrono::DateTime::parse_from_rfc3339(first.finished_at.as_ref().unwrap()).unwrap().timestamp_millis())
    );
    let second = outbox.reserve("fixture", &request()).await.unwrap();
    // The failed transport schedules its next turn after elapsed I/O plus backoff.
    // Before then the worker must report the unchanged range without dispatching it.
    let mut errors = 0;
    for _ in 0..2 {
        let mut due = None;
        worker
            .work_once(now, &culprit_read::cancellation::CollectionCancellation::default(), |before, result| {
                let before = before.expect("a pending range owns the destination attempt");
                assert_eq!(before.range_id, first_id);
                let retry_at = before.retry_at_ms.parse::<i64>().unwrap();
                if retry_at > now {
                    assert_eq!(&result.unwrap(), before);
                    due = Some(retry_at);
                } else {
                    assert_eq!(
                        result.unwrap_err().detail,
                        Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Transport))
                    );
                    errors += 1;
                }
                Ok(())
            })
            .await
            .unwrap();
        let Some(retry_at) = due else { break };
        now = retry_at;
    }
    assert_eq!(errors, 1);
    let mut second = second;
    sealed(&mut second).await;
    second.finish().await.unwrap();
    for _ in 0..12 {
        now += 1;
        worker
            .work_once(now, &culprit_read::cancellation::CollectionCancellation::default(), |_, _| Ok(()))
            .await
            .unwrap();
        if outbox.status(50, None).await.unwrap().captures == 0 {
            break;
        }
    }
    assert_eq!(outbox.status(50, None).await.unwrap().captures, 0);
    assert_eq!(store.recover(None, 50).await.unwrap().ranges.len(), 2);
    sink.available.store(true, Ordering::Release);
    for _ in 0..60 {
        let mut next = now + 1;
        worker
            .work_once(now, &culprit_read::cancellation::CollectionCancellation::default(), |_, result| {
                let status = result.unwrap();
                next = next.max(status.retry_at_ms.parse::<i64>().unwrap());
                Ok(())
            })
            .await
            .unwrap();
        now = next;
    }
    drop(worker);
    assert!(journal.pending(0, 50).await.unwrap().0.is_empty());
    assert_eq!(health.backlog().await.unwrap(), DeliveryBacklog::default());
    let error = journal.status(&first_id).await.err().unwrap();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::NotReady)));
    assert_eq!(
        sink.inner.physical_rows(&first_id).await.unwrap(),
        3,
        "one runtime row and its query and plan definitions"
    );
    assert_eq!(outbox.status(50, None).await.unwrap().charged_bytes, 0);
}
