//! A slow transfer remains bounded per batch and acknowledged progress survives a journal restart.

use super::driver::DeliveryDriver;
use super::driver::DeliveryPolicy;
use super::file_sink::FileTelemetrySink;
use super::journal::DeliveryJournal;
use super::journal::HydrationPriority;
use super::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects};
use super::recovery::*;
use super::sink::*;
use super::tests::contract;
use crate::collector::delivery::evidence::PreparedRange;
use async_trait::async_trait;
use culprit_core::evidence::{CommittedRange, RangeManifest, RecoveryPage};
use culprit_core::telemetry::*;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::receipts::ReceiptPage;
use culprit_evidence::delivery::recovery::RecoveryRead as _;
use culprit_evidence::delivery::{mutations::*, recovery::*};
use culprit_model::Result;
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    coverage::StateSourceCoverage,
    error_detail::DeliveryProblem,
    plan::digest,
    time::{SourceContinuity, TelemetryInterval},
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, CapturedRange, CollectionBudget, CollectionSubject, DeliveryPhase,
    DiagnosticCaptureRef, OutboxLimits, QueryHistoryDescription,
};
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

struct Transfers {
    store: Arc<ObjectRecoveryStore>,
    sink: FileTelemetrySink<NativeRange>,
    staged: Mutex<Vec<String>>,
    submitted: Mutex<Vec<String>>,
    pending_unavailable: AtomicBool,
    pending_calls: AtomicUsize,
}
#[async_trait]
impl RecoveryStore<NativeRange> for Transfers {
    async fn diagnostic_original_groups(
        &self,
        keys: &[String],
    ) -> Result<culprit_evidence::delivery::originals::OriginalHistoryLookup> {
        self.store.diagnostic_original_groups(keys).await
    }

    async fn pending_ranges(&self, cursor: Option<&str>, limit: u32, order: RecoveryOrder) -> Result<PendingPage> {
        self.pending_calls.fetch_add(1, Ordering::SeqCst);
        if self.pending_unavailable.load(Ordering::SeqCst) {
            return Err(DeliveryProblem::Transport.error());
        }
        self.store.pending_ranges(cursor, limit, order).await
    }
    async fn pending_diagnostic_inputs(&self, cursor: Option<&str>, limit: u32) -> Result<RecoveryPage> {
        self.store.pending_diagnostic_inputs(cursor, limit).await
    }
    async fn diagnostic_input_pending(&self, input: &DiagnosticCaptureRef, version: u32) -> Result<bool> {
        self.store.diagnostic_input_pending(input, version).await
    }
    async fn retire(&self, fence: &Fence, publication: &PublishedRange) -> Result<()> {
        self.store.retire(fence, publication).await
    }

    async fn diagnostic_heads(
        &self,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<culprit_evidence::delivery::heads::DiagnosticHeadPage> {
        self.store.diagnostic_heads(cursor, limit).await
    }

    async fn checkpoint_head(&self) -> Result<Option<String>> {
        self.store.checkpoint_head().await
    }
    async fn captured_range(&self, range: &CapturedRange) -> Result<Option<CaptureIdentity>> {
        self.store.captured_range(range).await
    }
}
#[async_trait::async_trait]
impl culprit_evidence::delivery::recovery::RecoveryRead<NativeRange> for Transfers {
    fn id(&self) -> &str {
        self.store.id()
    }
    async fn load(&self, id: &str) -> Result<RangeManifest> {
        self.store.load(id).await
    }
    async fn capture_manifest(&self, capture: &culprit_model::CaptureIdentity) -> Result<RangeManifest> {
        self.store.capture_manifest(capture).await
    }
    async fn open_object(&self, batch: &PayloadObject) -> Result<RecoveryReader> {
        self.store.open_object(batch).await
    }
}
#[async_trait::async_trait]
impl culprit_evidence::delivery::mutations::RecoveryWrite<NativeRange> for Transfers {
    async fn stage(&self, batch: &PayloadObject, path: &Path) -> Result<StagedBatch> {
        self.staged.lock().unwrap().push(path.file_name().unwrap().to_string_lossy().into());
        tokio::time::sleep(Duration::from_millis(300)).await;
        self.store.stage(batch, path).await
    }
    async fn earlier_commit(&self, fence: &Fence, manifest: &RangeManifest) -> Result<Option<CommitReceipt>> {
        self.store.earlier_commit(fence, manifest).await
    }
    async fn prepare(&self, manifest: &RangeManifest, staged: &[StagedBatch]) -> Result<()> {
        self.store.prepare(manifest, staged).await
    }
    async fn commit(
        &self,
        fence: &Fence,
        head: Option<&str>,
        range: &PreparedCommit<NativeRange>,
    ) -> Result<CommitReceipt> {
        self.store.commit(fence, head, range).await
    }
}

#[async_trait]
impl TelemetrySink<NativeRange> for Transfers {
    async fn validate_contract(&self, contract: &Contract) -> Result<()> {
        self.sink.validate_contract(contract).await
    }
    async fn dispatch(&self, range: &CommittedRange, attempt: &DeliveryAttempt, batch: &str) -> Result<Submission> {
        self.submitted.lock().unwrap().push(batch.into());
        tokio::time::sleep(Duration::from_millis(300)).await;
        self.sink.dispatch(range, attempt, batch).await
    }
    async fn receipts(&self, range: &CommittedRange, cursor: Option<&str>, limit: u32) -> Result<ReceiptPage> {
        self.sink.receipts(range, cursor, limit).await
    }
    async fn publish(&self, range: &VerifiedRange<NativeRange>, attempt: &DeliveryAttempt) -> Result<Publication> {
        self.sink.publish(range, attempt).await
    }
    async fn publication_visible(&self, publication: &Publication, range: &CommittedRange) -> Result<bool> {
        self.sink.publication_visible(publication, range).await
    }
}
pub(super) fn quiet_activity(root: &Path) -> PreparedRange<NativeRange> {
    let request = CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    let capture = CaptureIdentity {
        observation_id: "quiet-activity".into(),
        revision: Some(CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: "1".into() }),
    };
    let source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: culprit_model::DatabaseIdentity::server(engine_ids::MSSQL, "db", "fixture.invalid", 1433, None).into(),
        source: "activity".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            database_writable: None,
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            epoch: Some("native-epoch".into()),
            observed_from: "2020-01-01T06:00:00Z".into(),
            observed_until: "2020-01-01T06:00:01Z".into(),
            at: "2020-01-01T06:00:00Z".into(),
            scope: culprit_model::MeasurementScope::Database,
            native_rows: 0,
            counted: Default::default(),
            observations: 0,
            coverage: StateSourceCoverage::collected("activity".into(), 0),
        }),
    };
    let path = root.join("capture");
    let mut writer = crate::collector::record_verification::create(&path, request, capture, None).unwrap();
    writer.describe(source).unwrap();
    for index in 0..writer.manifest.files.len() {
        assert!(writer.write_page(index, &[]).unwrap().is_none());
        writer.seal(index).unwrap();
    }
    writer.confirm_source(SourceCompletion::Verified).unwrap();
    crate::collector::outbox::prepare_native_range(&path, &writer.finish(4).unwrap(), contract(), vec![]).unwrap()
}
pub(super) fn empty_query_history(root: &Path) -> PreparedRange<NativeRange> {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::QueryHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T07:00:00Z".into(),
        },
        budget: Default::default(),
    };
    let source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: culprit_model::DatabaseIdentity::server(engine_ids::MSSQL, "db", "fixture.invalid", 1433, None).into(),
        source: "query-store".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::QueryHistory(QueryHistoryDescription {
            recording: culprit_protocol::IntervalRecording::Throughout,
            query_ids: culprit_protocol::QueryIdGeneration::InTarget,
            acquisition_owner: None,
            population_binding: culprit_protocol::QueryHistoryPopulationBinding::Unknown,
            population_catalog: None,
            interval: TelemetryInterval {
                native_id: "1".into(),
                from: "2020-01-01T06:00:00Z".into(),
                until: "2020-01-01T07:00:00Z".into(),
            },
            unlisted: vec![],
            dimensions: Default::default(),
            native_properties: Default::default(),
            waits: None,
        }),
    };
    let capture = CaptureIdentity {
        observation_id: "history".into(),
        revision: Some(CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: "1".into() }),
    };
    let path = root.join("history");
    let mut writer = crate::collector::record_verification::create(&path, request, capture, None).unwrap();
    writer.describe(source).unwrap();
    for index in 0..4 {
        writer.seal(index).unwrap();
    }
    writer.confirm_source(SourceCompletion::Verified).unwrap();
    crate::collector::outbox::prepare_native_range(&path, &writer.finish(4).unwrap(), contract(), vec![]).unwrap()
}
pub(super) fn empty_diagnostics(
    root: &Path,
    parent: &culprit_core::evidence::RangeManifest,
    sequence: u64,
) -> PreparedRange<NativeRange> {
    empty_diagnostics_for_version(root, parent, sequence, DIAGNOSTIC_CONTROLLER_VERSION)
}
pub(super) fn empty_diagnostics_for_version(
    root: &Path,
    parent: &culprit_core::evidence::RangeManifest,
    sequence: u64,
    controller_version: u32,
) -> PreparedRange<NativeRange> {
    let parent = culprit_evidence::delivery::heads::capture_reference(parent).unwrap();
    let step_id = digest(format!("step-{sequence}").as_bytes());
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::Diagnostics {
            parent: parent.clone(),
            controller_version,
            step_id: step_id.clone(),
        },
        budget: Default::default(),
    };
    let source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: culprit_model::DatabaseIdentity::server(engine_ids::MSSQL, "db", "fixture.invalid", 1433, None).into(),
        source: DIAGNOSTICS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
            refusals: Default::default(),
            parent: parent.clone(),
            controller_version,
            step_id,
            analyzed_at: culprit_model::UtcInstant::parse("2020-01-01T06:03:00Z").unwrap(),
            records: 0,
            checkpoint_records: 1,
            scope_bindings: Default::default(),
        }),
    };
    let mut part = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version,
        target: source.target.clone(),
        input: parent,
        part: 0,
        parts: 1,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![],
    };
    part.id = part.expected_id().unwrap();
    let capture = CaptureIdentity {
        observation_id: format!("diagnostic-{sequence}"),
        revision: Some(CaptureRevision {
            outbox_id: "outbox".into(),
            owner_epoch: "1".into(),
            sequence: sequence.to_string(),
        }),
    };
    let path = root.join(&capture.observation_id);
    let mut writer = crate::collector::record_verification::create(&path, request, capture, None).unwrap();
    writer.describe(source).unwrap();
    writer.seal(0).unwrap();
    writer.begin_page(1).unwrap();
    assert!(writer.write_page(1, &[TelemetryRecord::DiagnosticCheckpoint(part)]).unwrap().is_none());
    writer.seal(1).unwrap();
    writer.confirm_source(SourceCompletion::Verified).unwrap();
    crate::collector::outbox::prepare_native_range(&path, &writer.finish(0).unwrap(), contract(), vec![]).unwrap()
}
// Transfer latency belongs to virtual time; filesystem scheduling must not spend the synthetic request budget.
#[tokio::test(start_paused = true)]
async fn transfers_larger_than_one_operation_budget_resume_at_the_next_batch_after_restart() {
    let root = tempfile::tempdir().unwrap();
    let range = empty_query_history(root.path());
    let id = range.manifest().range_id.clone();
    let store = Arc::new(
        ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&root.path().join("recovery")),
            contract(),
        )
        .await
        .unwrap(),
    );
    let owner = store.acquire().await.unwrap();
    let transfers = Transfers {
        sink: FileTelemetrySink::create(&root.path().join("sink"), contract(), store.clone()).unwrap(),
        store,
        staged: Mutex::new(vec![]),
        submitted: Mutex::new(vec![]),
        pending_unavailable: AtomicBool::new(false),
        pending_calls: AtomicUsize::new(0),
    };
    let policy = DeliveryPolicy { request_timeout_ms: 1000, visibility_delay_ms: 1, ..Default::default() };
    let path = root.path().join("delivery");
    let mut journal = DeliveryJournal::create(&path, contract()).unwrap();
    journal.register(&range).await.unwrap();
    let mut now = 0;
    // Reopen the journal after every turn, including between stage acknowledgements and dispatch acknowledgements.
    let mut retired = false;
    for _ in 0..32 {
        let state = {
            let capabilities = crate::collector::delivery::committed_cache::CommittedRangeCache::default();
            let driver = DeliveryDriver::new(&journal, &transfers, &transfers, &capabilities, policy).unwrap();
            driver.step(&id, &owner, now).await.unwrap()
        };
        now += 1000;
        if state.phase == DeliveryPhase::Retired {
            retired = true;
            break;
        }
        drop(journal);
        journal = DeliveryJournal::open(&path, contract()).unwrap();
    }
    assert!(retired);
    {
        let staged = transfers.staged.lock().unwrap();
        assert_eq!(staged.len(), 4);
        assert_eq!(staged.iter().collect::<std::collections::BTreeSet<_>>().len(), 4);
        let submitted = transfers.submitted.lock().unwrap();
        assert_eq!(submitted.len(), 4); // All four query-history streams have explicit successful empty receipts.
        assert_eq!(submitted.iter().collect::<std::collections::BTreeSet<_>>().len(), 4);
    }
    assert!(transfers.diagnostic_heads(None, 10).await.unwrap().heads.is_empty());
    let reopened = ObjectRecoveryStore::open(
        NativeRecovery::fixture(),
        FileObjects::at(&root.path().join("recovery")),
        contract(),
    )
    .await
    .unwrap();
    assert_eq!(reopened.load(&id).await.unwrap(), *range.manifest());
    assert!(reopened.pending_ranges(None, 10, RecoveryOrder::OldestFirst).await.unwrap().range_ids.is_empty());
}

#[tokio::test]
async fn an_unavailable_pending_index_does_not_block_already_committed_analytical_delivery() {
    use super::worker::{DeliveryJournals, DeliveryWorker};
    use crate::collector::outbox::Outbox;
    use tokio_util::sync::CancellationToken;
    let root = tempfile::tempdir().unwrap();
    let prepared = super::tests::prepared(root.path(), 1);
    let store = Arc::new(
        ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&root.path().join("recovery")),
            contract(),
        )
        .await
        .unwrap(),
    );
    let owner = store.acquire().await.unwrap();
    let committed = stage_and_commit(&*store, &owner, None, &prepared).await.unwrap();
    let transfers = Transfers {
        sink: FileTelemetrySink::create(&root.path().join("sink"), contract(), store.clone()).unwrap(),
        store: store.clone(),
        staged: Mutex::new(vec![]),
        submitted: Mutex::new(vec![]),
        pending_unavailable: AtomicBool::new(true),
        pending_calls: AtomicUsize::new(0),
    };
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    let mut archive = DeliveryJournal::create(&root.path().join("archive"), contract()).unwrap();
    let mut analytical = DeliveryJournal::create(&root.path().join("analytical"), contract()).unwrap();
    analytical.restore(&committed, HydrationPriority::Historical, 0).await.unwrap();
    let mut worker = DeliveryWorker::new(
        outbox.delivery(),
        DeliveryJournals { archive: &mut archive, analytical: &mut analytical },
        &transfers,
        &transfers,
        owner.clone(),
        contract(),
        DeliveryPolicy { visibility_delay_ms: 1, retry_delay_ms: 1, ..Default::default() },
    )
    .unwrap();
    let mut published = false;
    let mut checked_visibility_delay = false;
    for now in 0..16 {
        let mut visibility_check = None;
        worker
            .work_once(now * 1000, &CancellationToken::new(), |_, result| {
                match result {
                    Ok(entry) => {
                        published |= matches!(entry.phase, DeliveryPhase::Published | DeliveryPhase::Retired);
                        if entry.phase == DeliveryPhase::AwaitingData {
                            visibility_check = Some(entry.retry_at_ms.parse::<i64>().unwrap());
                        }
                    }
                    Err(error) => {
                        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Transport)))
                    }
                }
                Ok(())
            })
            .await
            .unwrap();
        if let Some(due) = visibility_check {
            worker
                .work_once(due - 1, &CancellationToken::new(), |before, result| {
                    assert!(before.is_none() && result.is_err(), "a range waiting for visibility ran early");
                    Ok(())
                })
                .await
                .unwrap();
            checked_visibility_delay = true;
        }
        if published {
            break;
        }
    }
    assert!(checked_visibility_delay);
    assert!(
        published,
        "pending-index discovery is not a prerequisite for delivering locally registered committed work"
    );
    assert_eq!(transfers.sink.physical_rows(&committed.manifest().range_id).await.unwrap(), 1);
    read_publication(&transfers, &committed).await.unwrap();
}

#[tokio::test]
async fn metadata_backpressure_keeps_bounded_verified_candidates_without_repeated_remote_reads() {
    use super::worker::{DeliveryJournals, DeliveryWorker};
    use crate::collector::outbox::Outbox;
    use tokio_util::sync::CancellationToken;
    let root = tempfile::tempdir().unwrap();
    let first = super::tests::prepared(root.path(), 1);
    let second = super::tests::prepared(root.path(), 2);
    let store = Arc::new(
        ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&root.path().join("recovery")),
            contract(),
        )
        .await
        .unwrap(),
    );
    let owner = store.acquire().await.unwrap();
    let first = stage_and_commit(&*store, &owner, None, &first).await.unwrap();
    let second = stage_and_commit(&*store, &owner, Some(&first.manifest().range_id), &second).await.unwrap();
    let transfers = Transfers {
        sink: FileTelemetrySink::create(&root.path().join("sink"), contract(), store.clone()).unwrap(),
        store: store.clone(),
        staged: Mutex::new(vec![]),
        submitted: Mutex::new(vec![]),
        pending_unavailable: AtomicBool::new(false),
        pending_calls: AtomicUsize::new(0),
    };
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    let mut archive = DeliveryJournal::create(&root.path().join("archive"), contract()).unwrap();
    let mut analytical = DeliveryJournal::create(&root.path().join("analytical"), contract()).unwrap();
    analytical.restore(&first, HydrationPriority::Historical, 0).await.unwrap();
    let accounting = rusqlite::Connection::open(root.path().join("analytical/delivery.sqlite3")).unwrap();
    // Simulate an already charged metadata set without writing hundreds of MiB in a unit test.
    accounting
        .execute(
            "UPDATE delivery_manifests SET bytes=?1",
            [i64::try_from(super::journal::MAX_IMMUTABLE_BYTES).unwrap()],
        )
        .unwrap();
    accounting
        .execute("UPDATE deliveries SET state=json_set(state,'$.phase','quarantined'),phase='quarantined'", [])
        .unwrap();
    let mut worker = DeliveryWorker::new(
        outbox.delivery(),
        DeliveryJournals { archive: &mut archive, analytical: &mut analytical },
        &transfers,
        &transfers,
        owner.clone(),
        contract(),
        DeliveryPolicy::default(),
    )
    .unwrap();
    for now in [0, 1000, 2000, 3000, 4000, 7000] {
        worker
            .work_once(now, &CancellationToken::new(), |_, result| {
                result.unwrap();
                Ok(())
            })
            .await
            .unwrap();
    }
    assert_eq!(
        transfers.pending_calls.load(Ordering::SeqCst),
        2,
        "a quota-deferred manifest must not be downloaded on every turn"
    );
    transfers.pending_unavailable.store(true, Ordering::SeqCst);
    accounting.execute("UPDATE delivery_manifests SET bytes=length(CAST(manifest AS BLOB))", []).unwrap();
    worker
        .work_once(13_000, &CancellationToken::new(), |_, result| {
            result.unwrap();
            Ok(())
        })
        .await
        .unwrap();
    drop(worker);
    assert_eq!(transfers.pending_calls.load(Ordering::SeqCst), 2);
    assert_eq!(analytical.status(&second.manifest().range_id).await.unwrap().phase, DeliveryPhase::DispatchPending);
}

#[tokio::test]
async fn cold_recovery_admits_fresh_commits_without_traversing_the_historical_backlog() {
    use super::worker::{DeliveryJournals, DeliveryWorker};
    use crate::collector::outbox::Outbox;
    use tokio_util::sync::CancellationToken;
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(
        ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&root.path().join("recovery")),
            contract(),
        )
        .await
        .unwrap(),
    );
    let owner = store.acquire().await.unwrap();
    let mut head = None;
    for sequence in 1..=40 {
        let prepared = super::tests::prepared(root.path(), sequence);
        let committed = stage_and_commit(&*store, &owner, head.as_deref(), &prepared).await.unwrap();
        head = Some(committed.manifest().range_id.clone());
    }
    let newest = head.unwrap();
    let sink = FileTelemetrySink::create(&root.path().join("sink"), contract(), store.clone()).unwrap();
    let mut outbox = Outbox::create_remote(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        OutboxLimits::default(),
        store.id(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    let mut archive = DeliveryJournal::create(&root.path().join("archive"), contract()).unwrap();
    let mut analytical = DeliveryJournal::create(&root.path().join("analytical"), contract()).unwrap();
    let mut worker = DeliveryWorker::new(
        outbox.delivery(),
        DeliveryJournals { archive: &mut archive, analytical: &mut analytical },
        &*store,
        &sink,
        owner.clone(),
        contract(),
        DeliveryPolicy::default(),
    )
    .unwrap();
    for now in [0, 250] {
        worker.work_once(now, &CancellationToken::new(), |_, result| result.map(|_| ())).await.unwrap();
    }
    let fresh = super::tests::prepared(root.path(), 41);
    let fresh = stage_and_commit(&*store, &owner, Some(&newest), &fresh).await.unwrap();
    // The remote commit is not a local notification. Periodic discovery must also interrupt an old traversal.
    worker.work_once(60_001, &CancellationToken::new(), |_, result| result.map(|_| ())).await.unwrap();
    drop(worker);
    assert!(
        analytical.status(&newest).await.is_ok(),
        "current committed observations must be admitted while cold recovery still owns a historical cursor"
    );
    assert!(analytical.status(&fresh.manifest().range_id).await.is_ok());
}
