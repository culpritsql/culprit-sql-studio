use super::*;
use crate::capture_fixtures::mssql_test_ext::ActivityWaitFocusMssqlTestExt;
use culprit_core::evidence::NativeRange;
use culprit_core::evidence::RangeManifest;
use culprit_core::evidence::{CommittedRange, RecoveryPage};
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::heads::DiagnosticHeadPage;
use culprit_evidence::delivery::mutations::Fence;
use culprit_evidence::delivery::{mutations::*, recovery::*};
use culprit_model::ErrorDetail;
use culprit_model::{
    CaptureIdentity,
    coverage::StateSourceCoverage,
    error_detail::{DeliveryProblem, OutboxProblem},
    plan::digest,
};
use culprit_native_collector::collector::delivery::diagnostic_recovery::load_diagnostic_checkpoint;
use culprit_native_collector::collector::delivery::diagnostic_recovery::load_diagnostic_input;
use culprit_native_collector::collector::delivery::evidence::PreparedRange;
use culprit_native_collector::collector::delivery::object_store::{
    NativeRecovery, ObjectRecoveryStore, files::FileObjects,
};
use culprit_native_collector::collector::delivery::recovery::*;
use culprit_native_collector::collector::delivery::sink::PublishedRange;
use culprit_native_collector::collector::outbox::{DiagnosticInputState, OutboxDelivery};
use culprit_protocol::ArchiveOutbox;
use culprit_protocol::{
    CapturedRange, DiagnosisRefusal, DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef,
    NativeRecordIdentity,
};
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, ReadBuf};
use tokio_util::sync::CancellationToken;

struct ColdCapture {
    harness: Harness,
    store: Arc<ObjectRecoveryStore>,
    focus: ActivityWaitFocus,
    input: CaptureIdentity,
    original: (CollectionDescription, ExportedRecord),
    checkpoint: DiagnosticCheckpoint,
    payload_object: String,
    owner: Fence,
    archive: tempfile::TempDir,
}
impl ColdCapture {
    async fn new() -> Self {
        Self::with_question(false).await
    }
    /// The fleet always says which question a read is to answer.
    async fn with_question(asked: bool) -> Self {
        let archive = tempfile::tempdir().unwrap();
        let contract = Contract::new(
            "pipeline".into(),
            "shard".into(),
            "file:warehouse".into(),
            digest(b"diagnostic-recovery-schema"),
        )
        .unwrap();
        let store = Arc::new(
            ObjectRecoveryStore::create(
                NativeRecovery::fixture(),
                FileObjects::at(&archive.path().join("recovery")),
                contract.clone(),
            )
            .await
            .unwrap(),
        );
        let owner = store.acquire().await.unwrap();
        let mut hot = Harness::with_recovery_store(Some(store.id())).await;
        hot.outbox.begin_remote_epoch(&owner, 0).await.unwrap();
        let parent = hot.capture(baseline(0, vec![participant()])).await;
        assert_eq!(hot.work(1).await, 1);
        let focus = hot.focus(&parent).await;
        let original = hot.outbox.diagnostic_evidence(&focus.participant().parent).await.unwrap();
        let native = archive_capture(&hot.outbox, store.as_ref(), &owner, &contract, &parent).await;
        let payload_object = native.manifest().batches[0].object.clone();
        let derived = hot
            .outbox
            .status(10, None)
            .await
            .unwrap()
            .entries
            .into_iter()
            .find(|entry| matches!(entry.request.selection, CollectionSelection::Diagnostics { .. }))
            .unwrap()
            .capture;
        archive_capture(&hot.outbox, store.as_ref(), &owner, &contract, &derived).await;
        if asked {
            let incident = hot.checkpoint().await.episodes.remove(0);
            let mut question = crate::capture_fixtures::investigations::investigation_fixture().intent;
            question.focus = focus.clone().into_diagnostic_focus();
            (question.episode_id, question.episode_revision) = (incident.id.clone(), incident.revision);
            question.qualification.measured_mut().unwrap().scope = RecipeCostScope::Activity(incident.scope.clone());
            assert!(question.is_valid());
            hot.question = Some(question);
        }
        let input = hot.capture(missing(focus.clone(), 10)).await;
        let focused = archive_capture(&hot.outbox, store.as_ref(), &owner, &contract, &input).await;
        let pending = store.pending_diagnostic_inputs(None, 10).await.unwrap();
        assert_eq!(pending.ranges.len(), 1, "the original parent has already been analyzed");
        assert_eq!(pending.ranges[0].capture, input);
        let head = store.diagnostic_heads(None, 10).await.unwrap();
        assert_eq!(head.heads.len(), 1);
        let recovered = load_diagnostic_checkpoint(store.as_ref(), &head.heads[0]).await.unwrap();
        let checkpoint = recovered.checkpoint().clone();
        let calls = hot.calls.clone();
        let Harness { outbox, root, .. } = hot;
        drop(outbox);
        drop(root);

        let mut harness = Harness::with_recovery_store(Some(store.id())).await;
        harness.calls = calls;
        harness.outbox.restore_diagnostics(recovered).await.unwrap();
        harness
            .outbox
            .restore_diagnostic_input(
                "fixture",
                load_diagnostic_input(store.as_ref(), &focused.manifest().range_id).await.unwrap(),
                store.as_ref(),
            )
            .await
            .unwrap();
        harness.outbox.begin_diagnostic_epoch(&owner, pending.high_sequence).await.unwrap();
        assert_eq!(harness.checkpoint().await, checkpoint);
        assert_missing_parent(&harness.outbox, &focus.participant().parent).await;
        Self { harness, store, focus, input, original, checkpoint, payload_object, owner, archive }
    }
    async fn assert_untouched(&self) {
        assert_missing_parent(&self.harness.outbox, &self.focus.participant().parent).await;
        assert_eq!(self.harness.checkpoint().await, self.checkpoint);
        let pending = self.harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
        assert_eq!(pending.parent.capture, self.input);
        let status = self.harness.outbox.status(10, None).await.unwrap();
        assert_eq!((status.captures, status.source_debts, status.unfinished), (0, 0, 0));
        assert_eq!(self.harness.calls.counts(), [2, 2, 2, 2]);
    }
}
pub(super) async fn archive_capture(
    outbox: &Outbox,
    store: &dyn RecoveryStore<NativeRange>,
    fence: &Fence,
    contract: &Contract,
    capture: &CaptureIdentity,
) -> CommittedRange {
    let prepared: PreparedRange<NativeRange> =
        outbox.delivery().prepare(&capture.observation_id, contract.clone(), vec![]).await.unwrap();
    let head = store.checkpoint_head().await.unwrap();
    stage_and_commit(store, fence, head.as_deref(), &prepared).await.unwrap()
}
async fn assert_missing_parent(outbox: &Outbox, parent: &DiagnosticEvidenceRef) {
    assert_eq!(
        outbox.diagnostic_evidence(parent).await.unwrap_err().detail,
        Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture))
    );
}

#[derive(Default)]
pub(super) struct Reads {
    eof: tokio::sync::Notify,
    metadata: AtomicU32,
    opened: AtomicU32,
    active: AtomicU32,
    lookups: AtomicU32,
    taken_over: AtomicU32,
}
pub(super) struct RecoveryProbe {
    store: Arc<ObjectRecoveryStore>,
    /// The only payload that may be read, or any of them.
    object: Option<String>,
    reads: Arc<Reads>,
    advertised: Option<RangeManifest>,
    stall_at_eof: bool,
    meanwhile: Option<Meanwhile>,
}
/// What the archive gets done while it answers. Beside every lookup and every payload it takes over one more output
/// and clears it from the queue.
struct Meanwhile {
    delivery: OutboxDelivery,
    outputs: std::sync::Mutex<Vec<CommittedRange>>,
}
impl Meanwhile {
    async fn take_next(&self) -> Result<bool> {
        let next = self.outputs.lock().unwrap().pop();
        let Some(output) = next else { return Ok(false) };
        ArchiveOutbox::mark_archived(&self.delivery, &output).await?;
        assert!(self.delivery.evict(&output).await?, "a settled output leaves the queue");
        Ok(true)
    }
}
/// A real archive that never rests, so its answers arrive in a queue that keeps changing.
pub(super) fn busy_recovery_probe(
    store: ObjectRecoveryStore,
    delivery: OutboxDelivery,
    outputs: Vec<CommittedRange>,
) -> (RecoveryProbe, Arc<Reads>) {
    let reads = Arc::new(Reads::default());
    let probe = RecoveryProbe {
        store: Arc::new(store),
        object: None,
        reads: reads.clone(),
        advertised: None,
        stall_at_eof: false,
        meanwhile: Some(Meanwhile { delivery, outputs: std::sync::Mutex::new(outputs) }),
    };
    (probe, reads)
}
impl RecoveryProbe {
    async fn go_on(&self) -> Result<()> {
        if let Some(meanwhile) = &self.meanwhile
            && meanwhile.take_next().await?
        {
            self.reads.taken_over.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
}
pub(super) fn stalling_recovery_probe(store: Arc<ObjectRecoveryStore>, object: String) -> (RecoveryProbe, Arc<Reads>) {
    let reads = Arc::new(Reads::default());
    let object = Some(object);
    (
        RecoveryProbe { store, object, reads: reads.clone(), advertised: None, stall_at_eof: true, meanwhile: None },
        reads,
    )
}
impl Reads {
    pub(super) fn active_readers(&self) -> u32 {
        self.active.load(Ordering::SeqCst)
    }
    /// How often the archive was asked for earlier incidents, once for every try of an input.
    pub(super) fn lookups(&self) -> u32 {
        self.lookups.load(Ordering::SeqCst)
    }
    pub(super) fn taken_over(&self) -> u32 {
        self.taken_over.load(Ordering::SeqCst)
    }
}
struct EofStall {
    input: RecoveryReader,
    reads: Arc<Reads>,
    stalled: bool,
}
impl AsyncRead for EofStall {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.stalled {
            return Poll::Pending;
        }
        let before = output.filled().len();
        match self.input.as_mut().poll_read(cx, output) {
            Poll::Ready(Ok(())) if output.filled().len() == before => {
                self.stalled = true;
                self.reads.eof.notify_one();
                Poll::Pending
            }
            result => result,
        }
    }
}
impl Drop for EofStall {
    fn drop(&mut self) {
        self.reads.active.fetch_sub(1, Ordering::SeqCst);
    }
}
#[async_trait::async_trait]
impl RecoveryStore<NativeRange> for RecoveryProbe {
    async fn diagnostic_original_groups(
        &self,
        keys: &[String],
    ) -> Result<culprit_evidence::delivery::originals::OriginalHistoryLookup> {
        self.reads.lookups.fetch_add(1, Ordering::SeqCst);
        let answer = self.store.diagnostic_original_groups(keys).await?;
        self.go_on().await?;
        Ok(answer)
    }

    async fn checkpoint_head(&self) -> Result<Option<String>> {
        panic!("parent lookup does not enumerate history")
    }
    async fn captured_range(&self, _: &CapturedRange) -> Result<Option<CaptureIdentity>> {
        panic!("no native discovery")
    }
    async fn pending_ranges(&self, _: Option<&str>, _: u32, _: RecoveryOrder) -> Result<PendingPage> {
        panic!("no delivery enumeration")
    }
    async fn pending_diagnostic_inputs(&self, _: Option<&str>, _: u32) -> Result<RecoveryPage> {
        panic!("input is already selected")
    }
    async fn diagnostic_input_pending(&self, input: &DiagnosticCaptureRef, version: u32) -> Result<bool> {
        self.store.diagnostic_input_pending(input, version).await
    }
    async fn diagnostic_heads(&self, _: Option<&str>, _: u32) -> Result<DiagnosticHeadPage> {
        panic!("checkpoint is already restored")
    }

    async fn retire(&self, _: &Fence, _: &PublishedRange) -> Result<()> {
        panic!("analysis never retires delivery")
    }
}
#[async_trait::async_trait]
impl culprit_evidence::delivery::recovery::RecoveryRead<NativeRange> for RecoveryProbe {
    fn id(&self) -> &str {
        self.store.id()
    }
    async fn load(&self, range_id: &str) -> Result<RangeManifest> {
        self.reads.metadata.fetch_add(1, Ordering::SeqCst);
        self.store.load(range_id).await
    }
    async fn capture_manifest(&self, capture: &CaptureIdentity) -> Result<RangeManifest> {
        self.reads.metadata.fetch_add(1, Ordering::SeqCst);
        match &self.advertised {
            Some(manifest) => {
                assert_eq!(&manifest.capture, capture);
                Ok(manifest.clone())
            }
            None => self.store.capture_manifest(capture).await,
        }
    }
    async fn open_object(&self, batch: &PayloadObject) -> Result<RecoveryReader> {
        if let Some(object) = &self.object {
            assert_eq!(&batch.object, object, "hydrate only the exact archived parent payload");
        }
        self.go_on().await?;
        let input = self.store.open_object(batch).await?;
        self.reads.opened.fetch_add(1, Ordering::SeqCst);
        if !self.stall_at_eof {
            return Ok(input);
        }
        self.reads.active.fetch_add(1, Ordering::SeqCst);
        Ok(Box::pin(EofStall { input, reads: self.reads.clone(), stalled: false }))
    }
}
#[async_trait::async_trait]
impl culprit_evidence::delivery::mutations::RecoveryWrite<NativeRange> for RecoveryProbe {
    async fn stage(&self, _: &PayloadObject, _: &Path) -> Result<StagedBatch> {
        panic!("analysis never stages recovery objects")
    }
    async fn earlier_commit(&self, _: &Fence, _: &RangeManifest) -> Result<Option<CommitReceipt>> {
        panic!("analysis never commits remote recovery")
    }
    async fn prepare(&self, _: &RangeManifest, _: &[StagedBatch]) -> Result<()> {
        panic!("analysis never commits remote recovery")
    }
    async fn commit(&self, _: &Fence, _: Option<&str>, _: &PreparedCommit<NativeRange>) -> Result<CommitReceipt> {
        panic!("analysis never commits remote recovery")
    }
}

pub(super) async fn reach_stalled_eof(reads: &Reads) {
    tokio::time::timeout(Duration::from_secs(5), reads.eof.notified())
        .await
        .expect("actual archived bytes reached their stalled EOF");
    assert_eq!(reads.opened.load(Ordering::SeqCst), 1);
    assert_eq!(reads.active.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_archived_already_analyzed_parent_is_hydrated_exactly_without_requeueing_it_after_volume_loss() {
    let mut cold = ColdCapture::new().await;
    let calls = cold.harness.calls.counts();
    let processed = analyze_pending(
        &mut cold.harness.outbox,
        &cold.harness.policies,
        &CancellationToken::new(),
        1,
        Some(cold.store.as_ref()),
    )
    .await
    .unwrap();
    assert_eq!(processed, 1);
    assert_eq!(cold.harness.calls.counts(), calls);
    assert_eq!(cold.harness.outbox.diagnostic_evidence(&cold.focus.participant().parent).await.unwrap(), cold.original);
    let revisions = cold.harness.revisions(&cold.input).await;
    assert_eq!(revisions.len(), 1);
    // The incident of a page goes on for a while after its last request, in case the page is wanted again.
    assert_eq!(cold.harness.checkpoint().await.episodes, std::slice::from_ref(&revisions[0].episode));
    assert_eq!(revisions[0].episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert_eq!(revisions[0].episode.first, cold.focus.participant().parent);
    assert!(
        cold.harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().is_none(),
        "hydrating historical evidence must not rerun its already committed original analysis"
    );
    let path = cold.harness.path.clone();
    drop(cold.harness.outbox);
    let mut reopened = Outbox::open(capture_admission(), &path).unwrap();
    assert_eq!(reopened.recover().await.unwrap().source_debts, 0);
    assert_eq!(reopened.diagnostic_evidence(&cold.focus.participant().parent).await.unwrap(), cold.original);
    assert!(reopened.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().is_none());
}

/// The archive answers, but it has lost the sample that this read was about.
#[tokio::test]
async fn a_read_whose_original_sample_is_lost_ends_its_question_and_other_databases_go_on() {
    for fault in ["deleted rows", "damaged rows", "deleted manifest"] {
        let mut cold = ColdCapture::with_question(true).await;
        let archive = cold.archive.path().join("recovery");
        let original = cold.store.capture_manifest(&cold.focus.participant().parent.capture).await.unwrap();
        let sequence = cold.store.diagnostic_heads(None, 1).await.unwrap().high_sequence;
        let object = match fault {
            "deleted manifest" => archive.join(format!("manifests/{}.json", original.digest().unwrap())),
            _ => archive.join(&cold.payload_object),
        };
        if fault.starts_with("deleted") { std::fs::remove_file(object) } else { std::fs::write(object, b"{}\n") }
            .unwrap();
        cold.harness.outbox.begin_remote_epoch(&cold.owner, sequence).await.unwrap();
        let mut request = participant();
        request.database = Some("other".into());
        let mut other = baseline(20, vec![request]);
        let CollectionTarget::Database(database) = &mut other.source.target else { panic!() };
        database.database = "other".into();
        let other = cold.harness.capture(other).await;

        let (outbox, policies) = (&mut cold.harness.outbox, &cold.harness.policies);
        let store = cold.store.as_ref();
        assert_eq!(analyze_pending(outbox, policies, &CancellationToken::new(), 9, Some(store)).await.unwrap(), 2);
        assert_eq!(cold.harness.revisions(&other).await.len(), 1, "{fault}");
        let revision = cold.harness.revisions(&cold.input).await.remove(0);
        assert!(revision.investigation.is_none() && !revision.episode.has_owed_question(), "{fault}");
        let expected = (DiagnosticLifecycle::Uncertain, DiagnosticAnalysisStatus::Unresolved);
        assert_eq!((revision.episode.lifecycle, revision.episode.analysis), expected, "{fault}");

        let diagnosis = cold.harness.derived_capture(&cold.input).await;
        let outbox = &cold.harness.outbox;
        if fault == "deleted manifest" {
            // Only its own earlier check allows the archive to take an incident whose first sample is gone.
            let checked = cold.store.diagnostic_heads(None, 1).await.unwrap().heads.remove(0).manifest_digest;
            let (kept, away) = (archive.join(format!("manifests/{checked}.json")), archive.join("away"));
            std::fs::rename(&kept, &away).unwrap();
            let delivery = outbox.delivery();
            let prepared = delivery.prepare(&diagnosis.observation_id, original.contract.clone(), vec![]);
            let (prepared, head) = (prepared.await.unwrap(), store.checkpoint_head().await.unwrap());
            assert!(stage_and_commit(store, &cold.owner, head.as_deref(), &prepared).await.is_err());
            std::fs::rename(&away, &kept).unwrap();
        }
        let diagnosis = archive_capture(outbox, store, &cold.owner, &original.contract, &diagnosis).await;
        assert_eq!(refusals(&diagnosis), [&DiagnosisRefusal::HistoryMissing], "{fault}");
    }
}

#[tokio::test]
async fn cancelling_a_cold_parent_read_at_eof_keeps_the_input_pending_and_never_caches_unverified_bytes() {
    let cold = ColdCapture::new().await;
    let reads = Arc::new(Reads::default());
    let recovery = RecoveryProbe {
        store: cold.store.clone(),
        object: Some(cold.payload_object.clone()),
        reads: reads.clone(),
        advertised: None,
        stall_at_eof: true,
        meanwhile: None,
    };
    let cancellation = CancellationToken::new();
    let stop = cancellation.clone();
    let processing = tokio::spawn(async move {
        let mut cold = cold;
        let result = analyze_pending(&mut cold.harness.outbox, &cold.harness.policies, &stop, 1, Some(&recovery)).await;
        (cold, result)
    });
    reach_stalled_eof(&reads).await;
    cancellation.cancel();
    let (cold, result) = tokio::time::timeout(Duration::from_secs(1), processing).await.unwrap().unwrap();
    assert_eq!(result.unwrap(), 0);
    assert_eq!(reads.active.load(Ordering::SeqCst), 0, "cancellation drops its owned read transport");
    cold.assert_untouched().await;
}

#[tokio::test]
async fn the_cold_parent_read_deadline_preserves_pending_input_and_drops_its_owned_transport() {
    let cold = ColdCapture::new().await;
    let reads = Arc::new(Reads::default());
    let recovery = RecoveryProbe {
        store: cold.store.clone(),
        object: Some(cold.payload_object.clone()),
        reads: reads.clone(),
        advertised: None,
        stall_at_eof: true,
        meanwhile: None,
    };
    let processing = tokio::spawn(async move {
        let mut cold = cold;
        let result = analyze_pending(
            &mut cold.harness.outbox,
            &cold.harness.policies,
            &CancellationToken::new(),
            1,
            Some(&recovery),
        )
        .await;
        (cold, result)
    });
    reach_stalled_eof(&reads).await;
    tokio::time::pause();
    tokio::time::advance(recovery_read_timeout()).await;
    let (cold, result) = processing.await.unwrap();
    tokio::time::resume();
    assert_eq!(result.unwrap(), 0, "a slow archive doesn't stop the collector");
    assert_eq!(reads.active.load(Ordering::SeqCst), 0, "deadline drops its owned read transport");
    cold.assert_untouched().await;
}

struct ArchivedCost {
    harness: Harness,
    store: Arc<ObjectRecoveryStore>,
    committed: CommittedRange,
    reference: DiagnosticEvidenceRef,
    original: (CollectionDescription, ExportedRecord),
    archive: tempfile::TempDir,
    _owner: Fence,
}
impl ArchivedCost {
    async fn new() -> Self {
        let archive = tempfile::tempdir().unwrap();
        let contract = Contract::new(
            "pipeline".into(),
            "shard".into(),
            "file:warehouse".into(),
            digest(b"qualification-artifact-schema"),
        )
        .unwrap();
        let store = Arc::new(
            ObjectRecoveryStore::create(
                NativeRecovery::fixture(),
                FileObjects::at(&archive.path().join("recovery")),
                contract.clone(),
            )
            .await
            .unwrap(),
        );
        let owner = store.acquire().await.unwrap();
        let proof = crate::capture_fixtures::investigations::investigation_fixture();
        let first = proof.record.record;
        let mut second = first.clone();
        let TelemetryRecord::Operational(observation) = &mut second else { panic!() };
        let culprit_core::ObservationBody::CounterSet(counters) = &mut observation.body else { panic!() };
        counters.identity.id = "second-native-cost-observation".into();
        observation.key = counters.key().unwrap();
        let mut source = proof.source;
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
        snapshot.records = 2;
        snapshot.sources = vec![StateSourceCoverage::collected(source.source.clone(), 2)];
        let frame = Frame { source, records: vec![first, second] };
        let mut harness = Harness::with_recovery_store(Some(store.id())).await;
        harness.outbox.begin_remote_epoch(&owner, 0).await.unwrap();
        let capture = harness.capture(frame.clone()).await;
        let committed = archive_capture(&harness.outbox, store.as_ref(), &owner, &contract, &capture).await;
        let row = ExportedRecord::new(&frame.source, &capture, frame.records[0].clone()).unwrap();
        let reference =
            DiagnosticEvidenceRef::from_export(&frame.source, &committed.manifest().capture_manifest_sha256, &row, 0)
                .unwrap();
        let original = (frame.source, row);
        Self { harness, store, committed, reference, original, archive, _owner: owner }
    }
    async fn evict(&self) {
        let delivery = self.harness.outbox.delivery();
        ArchiveOutbox::mark_archived(&delivery, &self.committed).await.unwrap();
        assert!(delivery.evict(&self.committed).await.unwrap());
        assert_missing_parent(&self.harness.outbox, &self.reference).await;
    }
    fn payload_path(&self) -> PathBuf {
        self.archive.path().join("recovery").join(&self.committed.manifest().batches[0].object)
    }
}

#[tokio::test]
async fn a_local_qualification_artifact_is_authoritative_and_archived_operational_evidence_stays_transient() {
    let mut artifact = ArchivedCost::new().await;
    assert_eq!(
        resolve_evidence(
            &mut artifact.harness.outbox,
            "fixture",
            &artifact.reference,
            None,
            &CancellationToken::new(),
        )
        .await
        .unwrap(),
        Some(artifact.original.clone())
    );
    finish_step(&mut artifact.harness.outbox).await.unwrap();
    let calls = artifact.harness.calls.counts();
    artifact.evict().await;
    let resolved = resolve_evidence(
        &mut artifact.harness.outbox,
        "fixture",
        &artifact.reference,
        Some(artifact.store.as_ref()),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(resolved, Some(artifact.original));
    assert_missing_parent(&artifact.harness.outbox, &artifact.reference).await;
    assert!(artifact.harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().is_none());
    assert_eq!(artifact.harness.calls.counts(), calls, "exact evidence resolution opens no source");
    assert_eq!(
        artifact
            .harness
            .outbox
            .diagnostic_input_state(&artifact.reference.capture_ref(), DIAGNOSTIC_CONTROLLER_VERSION)
            .await
            .unwrap(),
        DiagnosticInputState::Missing,
    );
}

#[tokio::test]
async fn a_nonzero_receipt_position_resolves_the_exact_native_record_in_its_committed_batch() {
    let mut artifact = ArchivedCost::new().await;
    let bytes = std::fs::read(artifact.payload_path()).unwrap();
    let row: ExportedRecord = serde_json::from_slice(bytes.split(|byte| *byte == b'\n').nth(1).unwrap()).unwrap();
    let reference =
        DiagnosticEvidenceRef::from_export(&artifact.original.0, &artifact.reference.manifest_sha256, &row, 1).unwrap();
    assert_ne!(reference.record_id, artifact.reference.record_id);
    artifact.evict().await;
    assert_eq!(
        resolve_evidence(
            &mut artifact.harness.outbox,
            "fixture",
            &reference,
            Some(artifact.store.as_ref()),
            &CancellationToken::new(),
        )
        .await
        .unwrap(),
        Some((artifact.original.0, row))
    );
}

#[tokio::test]
async fn a_recovered_activity_parent_can_be_pinned_without_becoming_consumed_or_requeued_work() {
    let mut cold = ColdCapture::new().await;
    let pending = cold.harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    let resolved = resolve_evidence(
        &mut cold.harness.outbox,
        "fixture",
        &cold.focus.participant().parent,
        Some(cold.store.as_ref()),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(resolved, Some(cold.original.clone()));
    assert_eq!(
        cold.harness
            .outbox
            .diagnostic_input_state(&cold.focus.participant().parent.capture_ref(), DIAGNOSTIC_CONTROLLER_VERSION)
            .await
            .unwrap(),
        DiagnosticInputState::EvidenceOnly,
        "evidence-only acknowledgement prevents enqueueing; it does not prove committed analysis"
    );
    assert_eq!(
        cold.harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap().parent,
        pending.parent
    );
    assert_eq!(cold.harness.outbox.status(10, None).await.unwrap().captures, 0);
    let episode = &cold.checkpoint.episodes[0];
    let mut intent = crate::capture_fixtures::investigations::investigation_fixture().intent;
    intent.focus = cold.focus.clone().into_diagnostic_focus();
    intent.episode_id = episode.id.clone();
    intent.episode_revision = episode.revision;
    intent.qualification.measured_mut().unwrap().scope = RecipeCostScope::Activity(episode.scope.clone());
    let key = intent.key().unwrap();
    cold.harness.outbox.pin_investigation_parent(&intent).await.unwrap().unwrap();
    assert_eq!(cold.harness.outbox.investigation_parent_keys().await.unwrap().as_slice(), std::slice::from_ref(&key));
    cold.harness.outbox.release_investigation_parent(&key).await.unwrap();
    assert_eq!(cold.harness.calls.counts(), [2, 2, 2, 2]);
}

#[tokio::test]
async fn wrong_manifest_position_hash_or_native_identity_cannot_hydrate_an_archived_parent() {
    let mut cold = ColdCapture::new().await;
    for mismatch in ["manifest", "ordinal", "payload", "record", "scope", "native"] {
        let mut reference = cold.focus.participant().parent.clone();
        match mismatch {
            "manifest" => reference.manifest_sha256 = digest(b"another original manifest").into(),
            "ordinal" => reference.row_ordinal += 1,
            "payload" => reference.payload_sha256 = digest(b"another original row").into(),
            "record" => reference.record_id = digest(b"another record identity").into(),
            "scope" => reference.source_scope_id = digest(b"another native scope"),
            _ => {
                let NativeRecordIdentity::Activity(key) = &mut reference.native_key else { panic!() };
                key.session.id = "another-native-session".into();
            }
        }
        let error = resolve_evidence(
            &mut cold.harness.outbox,
            "fixture",
            &reference,
            Some(cold.store.as_ref()),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)), "{mismatch}");
        cold.assert_untouched().await;
    }
}

#[tokio::test]
async fn archived_payload_truncation_is_rejected_even_when_the_selected_row_was_already_decoded() {
    let mut artifact = ArchivedCost::new().await;
    artifact.evict().await;
    let path = artifact.payload_path();
    let mut bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.pop(), Some(b'\n'), "remove only final framing, leaving valid selected-row JSON");
    std::fs::write(path, bytes).unwrap();
    let error = resolve_evidence(
        &mut artifact.harness.outbox,
        "fixture",
        &artifact.reference,
        Some(artifact.store.as_ref()),
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    assert_missing_parent(&artifact.harness.outbox, &artifact.reference).await;
    assert!(artifact.harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().is_none());
}

#[tokio::test]
async fn cancellation_at_an_operational_artifacts_eof_withholds_the_row_without_creating_cache_or_work() {
    let artifact = ArchivedCost::new().await;
    artifact.evict().await;
    let reads = Arc::new(Reads::default());
    let recovery = RecoveryProbe {
        store: artifact.store.clone(),
        object: Some(artifact.committed.manifest().batches[0].object.clone()),
        reads: reads.clone(),
        advertised: None,
        stall_at_eof: true,
        meanwhile: None,
    };
    let cancellation = CancellationToken::new();
    let stop = cancellation.clone();
    let processing = tokio::spawn(async move {
        let mut artifact = artifact;
        let result =
            resolve_evidence(&mut artifact.harness.outbox, "fixture", &artifact.reference, Some(&recovery), &stop)
                .await;
        (artifact, result)
    });
    reach_stalled_eof(&reads).await;
    cancellation.cancel();
    let (artifact, result) = tokio::time::timeout(Duration::from_secs(1), processing).await.unwrap().unwrap();
    assert!(result.unwrap().is_none());
    assert_eq!(reads.active.load(Ordering::SeqCst), 0);
    assert_missing_parent(&artifact.harness.outbox, &artifact.reference).await;
    assert!(artifact.harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().is_none());
}

#[tokio::test]
async fn a_corrupt_local_evidence_cache_is_never_hidden_by_an_archive_read() {
    let mut cold = ColdCapture::new().await;
    resolve_evidence(
        &mut cold.harness.outbox,
        "fixture",
        &cold.focus.participant().parent,
        Some(cold.store.as_ref()),
        &CancellationToken::new(),
    )
    .await
    .unwrap()
    .unwrap();
    let connection = rusqlite::Connection::open(cold.harness.path.join("journal.sqlite3")).unwrap();
    connection
        .execute(
            "UPDATE diagnostic_inputs SET restored_sha=?1 WHERE observation_id=?2",
            rusqlite::params![
                digest(b"altered cached evidence"),
                cold.focus.participant().parent.capture.observation_id
            ],
        )
        .unwrap();
    let reads = Arc::new(Reads::default());
    let recovery = RecoveryProbe {
        store: cold.store.clone(),
        object: Some(cold.payload_object.clone()),
        reads: reads.clone(),
        advertised: None,
        stall_at_eof: true,
        meanwhile: None,
    };
    let error = resolve_evidence(
        &mut cold.harness.outbox,
        "fixture",
        &cold.focus.participant().parent,
        Some(&recovery),
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::Integrity)));
    assert_eq!(reads.metadata.load(Ordering::SeqCst), 0);
    assert_eq!(reads.opened.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn archive_identity_and_advertised_manifest_changes_cannot_replace_the_exact_parent() {
    let mut cold = ColdCapture::new().await;
    let other_directory = tempfile::tempdir().unwrap();
    let other = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&other_directory.path().join("different-store")),
        cold.store.capture_manifest(&cold.focus.participant().parent.capture).await.unwrap().contract,
    )
    .await
    .unwrap();
    let error = resolve_evidence(
        &mut cold.harness.outbox,
        "fixture",
        &cold.focus.participant().parent,
        Some(&other),
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::DestinationChanged)));
    cold.assert_untouched().await;

    let mut changed = cold.store.capture_manifest(&cold.focus.participant().parent.capture).await.unwrap();
    changed.collected_from = "2001-01-01T00:00:00Z".into();
    changed.validate().unwrap();
    let reads = Arc::new(Reads::default());
    let recovery = RecoveryProbe {
        store: cold.store.clone(),
        object: Some(cold.payload_object.clone()),
        reads,
        advertised: Some(changed),
        stall_at_eof: false,
        meanwhile: None,
    };
    let error = resolve_evidence(
        &mut cold.harness.outbox,
        "fixture",
        &cold.focus.participant().parent,
        Some(&recovery),
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    cold.assert_untouched().await;
}
