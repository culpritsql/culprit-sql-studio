use super::*;
use crate::collector::delivery::driver::DeliveryPolicy;
use crate::collector::delivery::file_sink::FileTelemetrySink;
use crate::collector::delivery::journal::DeliveryJournal;
use crate::collector::delivery::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects};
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
use culprit_protocol::{DeliveryBacklog, DeliveryEntry, FleetCollectionEvent, OutboxLimits, TelemetryStream};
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
    fn source_notice(&self, _: &crate::collector::service::SourceNotice) -> Result<()> {
        unreachable!()
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum WorkerFault {
    CorruptAnalyticalManifest,
    MissingArchiveCapture,
    /// Gone after the archive took the capture into its journal.
    MissingPayload,
    /// Damaged after the archive had confirmed the capture.
    DamagedBeforeEviction,
    /// The version that archived the capture prepared another range from the same files.
    ArchivedByAnotherVersion,
    KeptByAnotherVersion,
    /// The archive has another range than the one it confirmed.
    ReplacedInArchive,
}

/// What the worker returned, what it reported, and what the Outbox still holds afterwards.
async fn run_worker_with_fault(fault: WorkerFault) -> (Result<()>, Vec<(bool, culprit_model::Error)>, OutboxStatus) {
    use culprit_collector::delivery::evidence::PreparedRange;
    use std::{fs, sync::Mutex, time::Duration};
    use tokio_util::sync::CancellationToken;

    let root = tempfile::tempdir().unwrap();
    let contract = Contract::new("pipeline".into(), "shard-0".into(), "file:test".into(), digest(b"schema")).unwrap();
    let store = Arc::new(
        ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&root.path().join("recovery")),
            contract.clone(),
        )
        .await
        .unwrap(),
    );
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
    outbox.begin_remote_epoch(&owner, 0).await.unwrap();
    let manifest = complete(&mut outbox).await;
    let observation = &manifest.capture.observation_id;
    let analytical_path = root.path().join("analytical");
    let mut analytical = DeliveryJournal::create(&analytical_path, contract.clone()).unwrap();
    let mut archive = DeliveryJournal::create(&root.path().join("archive"), contract.clone()).unwrap();
    let next_is_healthy = fault != WorkerFault::CorruptAnalyticalManifest;
    let prepared = outbox.delivery().prepare(observation, contract.clone(), vec![]).await.unwrap();
    let files = prepared.directory().to_owned();
    let other = {
        let mut manifest = prepared.manifest().clone();
        manifest.capture_manifest_sha256 = digest(b"another version");
        PreparedRange::for_fixture(manifest, files.clone())
    };
    let first = &prepared.manifest().range_id;
    let mut committed = None;
    let payload = files.join(TelemetryStream::QueryRuntime.file_name());
    match fault {
        WorkerFault::CorruptAnalyticalManifest => {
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
        WorkerFault::MissingArchiveCapture => fs::remove_dir_all(&files).unwrap(),
        WorkerFault::MissingPayload => {
            archive.register(&prepared).await.unwrap();
            fs::remove_file(&payload).unwrap();
        }
        WorkerFault::ArchivedByAnotherVersion => {
            archive.register(&other).await.unwrap();
        }
        WorkerFault::DamagedBeforeEviction | WorkerFault::KeptByAnotherVersion | WorkerFault::ReplacedInArchive => {
            let kept = if fault == WorkerFault::DamagedBeforeEviction { &prepared } else { &other };
            let kept = stage_and_commit(store.as_ref(), &owner, None, kept).await.unwrap();
            let confirmed = match fault {
                WorkerFault::ReplacedInArchive => prepared.manifest().digest().unwrap(),
                _ => kept.manifest_digest().to_owned(),
            };
            let marked = outbox.files.run(|| {
                let (observation, first, confirmed) = (observation.clone(), first.clone(), confirmed.clone());
                move |files| {
                    let mark = "UPDATE captures SET archive_range=?1,archive_digest=?2 WHERE observation_id=?3";
                    Ok(files.journal.test_conn().execute(mark, [&first, &confirmed, &observation]).unwrap())
                }
            });
            assert_eq!(marked.await.unwrap(), 1);
            if fault == WorkerFault::DamagedBeforeEviction {
                fs::write(&payload, vec![b' '; fs::metadata(&payload).unwrap().len() as usize]).unwrap();
            }
            committed = Some(kept);
        }
    }
    let left = || fs::read_dir(&files).map_or(0, Iterator::count);
    let left_before = left();
    if next_is_healthy {
        complete(&mut outbox).await;
    }

    let sink = FileTelemetrySink::create(&root.path().join("warehouse"), contract.clone(), store.clone()).unwrap();
    let mut worker = DeliveryWorker::new(
        outbox.delivery(),
        DeliveryJournals { archive: &mut archive, analytical: &mut analytical },
        store.as_ref(),
        &sink,
        owner.clone(),
        contract,
        DeliveryPolicy::default(),
    )
    .unwrap();
    let errors = Mutex::new(Vec::new());
    let cancellation = CancellationToken::new();
    let report = |previous: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
        match result {
            Err(error) => {
                assert!(local_operation_error_detail(&error).is_none());
                errors.lock().unwrap().push((previous.is_some(), error));
            }
            Ok(entry)
                if next_is_healthy
                    && entry.phase == culprit_protocol::DeliveryPhase::Committed
                    && entry.range_id != *first =>
            {
                cancellation.cancel();
            }
            Ok(_) => (),
        }
        Ok(())
    };
    let result = tokio::time::timeout(Duration::from_secs(60), worker.run(&cancellation, &report))
        .await
        .expect("the worker exits on a fatal storage failure, or after a commit");
    drop(worker);
    assert_eq!(left(), left_before, "the files of the first capture stay");
    if let Some(committed) = committed {
        assert_eq!(store.load(first).await.unwrap(), *committed.manifest(), "the archive keeps what it has");
    }
    (result.map_err(Error::from), errors.into_inner().unwrap(), outbox.status(50, None).await.unwrap())
}

#[tokio::test]
async fn an_early_analytical_journal_error_is_clean_at_the_range_reporter_and_worker_exit() {
    let (result, reports, _) = run_worker_with_fault(WorkerFault::CorruptAnalyticalManifest).await;
    let error = result.unwrap_err();
    assert!(local_operation_error_detail(&error).is_none());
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

/// The queue names the capture itself, with its connection and the broken rule.
#[tokio::test]
async fn a_capture_whose_files_were_removed_is_set_aside_without_a_second_report_and_the_next_one_is_archived() {
    let (result, reports, status) = run_worker_with_fault(WorkerFault::MissingArchiveCapture).await;
    result.unwrap();
    assert!(reports.is_empty(), "{reports:?}");
    assert_eq!((status.held().quarantined, status.ready), (1, 0));
}

/// The worker goes on with the next capture, and reports the first one once, under its range.
async fn reported_once_and_set_aside(fault: WorkerFault) -> culprit_model::Error {
    let (result, reports, status) = run_worker_with_fault(fault).await;
    result.unwrap();
    let [(true, error)] = reports.as_slice() else { panic!("{fault:?}: expected one report: {reports:?}") };
    assert_eq!((status.held().quarantined, status.ready), (1, 0), "{fault:?}");
    let rules: Vec<_> = status.quarantine_rules.by_rule.keys().map(ToString::to_string).collect();
    assert_eq!(rules, [error.diagnostic().unwrap().locator_in_test().unwrap()], "{fault:?}");
    error.clone()
}

#[tokio::test]
async fn a_payload_that_vanished_before_its_upload_is_reported_once_and_the_next_capture_is_archived() {
    let error = reported_once_and_set_aside(WorkerFault::MissingPayload).await;
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    let diagnostic = error.diagnostic().unwrap();
    assert_eq!(diagnostic.locator_in_test(), Some("delivery.object_store.stage.payload_exists"));
    assert!(matches!(
        diagnostic.class,
        Some(FailureClass::Io { kind: IoFailure::NotFound, code: Some(StorageCode::Os(code)) }) if code > 0
    ));
}

#[tokio::test]
async fn files_found_damaged_at_eviction_are_kept_and_the_event_says_that_the_archive_has_the_capture() {
    let error = reported_once_and_set_aside(WorkerFault::DamagedBeforeEviction).await;
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::OnlyArchiveIntact)));
}

#[tokio::test]
async fn a_capture_that_the_archive_has_as_another_range_is_set_aside_without_a_change_on_either_side() {
    for fault in [WorkerFault::ArchivedByAnotherVersion, WorkerFault::KeptByAnotherVersion] {
        let error = reported_once_and_set_aside(fault).await;
        let detail = culprit_model::ErrorDetail::Outbox(OutboxProblem::OnlyArchiveIntact);
        assert_eq!(error.detail, Some(detail), "{fault:?}");
        assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("outbox.archive.manifest_matches"), "{fault:?}");
    }
    // The archive no longer has the range that it confirmed, so the files here are the only copy.
    let (result, _, status) = run_worker_with_fault(WorkerFault::ReplacedInArchive).await;
    result.unwrap();
    assert_eq!((status.held().quarantined, status.ready), (1, 0));
    let rules: Vec<_> = status.quarantine_rules.by_rule.into_keys().collect();
    assert_eq!(rules, [culprit_collector::quarantine::only_copy().unwrap()]);
}

#[tokio::test]
async fn a_stalled_analytical_readback_does_not_block_new_native_archive_commits() {
    use crate::collector::service::run_delivery;
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;
    // This proves ownership independence, not a five-second filesystem throughput budget on every runner.
    const PROGRESS_WATCHDOG: Duration = Duration::from_secs(60);
    let root = tempfile::tempdir().unwrap();
    let contract = Contract::new("pipeline".into(), "shard-0".into(), "file:test".into(), digest(b"schema")).unwrap();
    let store = Arc::new(
        ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&root.path().join("recovery")),
            contract.clone(),
        )
        .await
        .unwrap(),
    );
    let owner = store.acquire().await.unwrap();
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    outbox.begin_remote_epoch(&owner, 0).await.unwrap();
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
        owner.clone(),
        contract.clone(),
        DeliveryPolicy { visibility_delay_ms: 1, request_timeout_ms: 300_000, ..Default::default() },
    )
    .unwrap();
    let cancellation = CancellationToken::new();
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
    let store = Arc::new(
        ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&root.path().join("recovery")),
            contract.clone(),
        )
        .await
        .unwrap(),
    );
    let owner = store.acquire().await.unwrap();
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        OutboxLimits { max_captures: 1, ..Default::default() },
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    outbox.begin_remote_epoch(&owner, 0).await.unwrap();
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
        owner.clone(),
        contract,
        policy,
    )
    .unwrap();
    let mut now = 0;
    for _ in 0..12 {
        worker
            .work_once(now, &tokio_util::sync::CancellationToken::new(), |_, result| {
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
    // The failed transport schedules its next turn after elapsed I/O plus backoff, and nothing is sent before it.
    let mut errors = 0;
    for _ in 0..12 {
        worker
            .work_once(now, &tokio_util::sync::CancellationToken::new(), |before, result| {
                let before = before.expect("a pending range owns the destination attempt");
                assert_eq!(before.range_id, first_id);
                assert!(before.retry_at_ms.parse::<i64>().unwrap() <= now);
                assert_eq!(
                    result.unwrap_err().detail,
                    Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Transport))
                );
                errors += 1;
                Ok(())
            })
            .await
            .unwrap();
        if errors > 0 {
            break;
        }
        now += 1_000;
    }
    assert_eq!(errors, 1);
    let mut second = second;
    sealed(&mut second).await;
    second.finish().await.unwrap();
    for _ in 0..12 {
        now += 1;
        worker.work_once(now, &tokio_util::sync::CancellationToken::new(), |_, _| Ok(())).await.unwrap();
        if outbox.status(50, None).await.unwrap().captures == 0 {
            break;
        }
    }
    assert_eq!(outbox.status(50, None).await.unwrap().captures, 0);
    assert_eq!(store.committed_ranges().await.unwrap().len(), 2);
    sink.available.store(true, Ordering::Release);
    for _ in 0..60 {
        let mut next = now + 1_000;
        worker
            .work_once(now, &tokio_util::sync::CancellationToken::new(), |_, result| {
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
