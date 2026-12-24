//! A queue takes back what it has room for, and the rest when delivery has made room.
use super::super::startup_tests::{NativeFrame, archive, capture_frame, inventory};
use super::*;
use crate::collector::{
    capture::test_capture_admission,
    delivery::{
        diagnostic_recovery::load_diagnostic_input, object_store::memory_fixture::MemoryBlobs,
        recovery::stage_and_commit,
    },
    outbox::{DiagnosticInputState, OutboxDelivery},
};
use culprit_core::{evidence::CommittedRange, telemetry::*};
use culprit_evidence::delivery::heads::capture_reference;
use culprit_evidence::delivery::object_store::transport::{
    ObjectRead, ObjectReadTransport, ObjectTransport, ObjectWrite, WriteCondition,
};
use culprit_model::{CaptureIdentity, Error, ErrorDetail, coverage::StateSourceCoverage, plan::digest};
use culprit_protocol::OutboxLimits;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

/// Every read goes through it, so a test decides what else happens at that moment.
#[derive(Clone, Default)]
struct Blobs {
    kept: Arc<MemoryBlobs>,
    silent: Arc<AtomicBool>,
    /// Delivery hears that the archive has this diagnosis while somebody else asks it something.
    settles: Arc<Mutex<Option<(OutboxDelivery, CommittedRange)>>>,
}
impl Blobs {
    fn answer(&self) -> Result<()> {
        if self.silent.load(Ordering::SeqCst) { Err(DeliveryProblem::Transport.error()) } else { Ok(()) }
    }
}
#[async_trait::async_trait]
impl ObjectReadTransport for Blobs {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        self.answer()?;
        let settled = self.settles.lock().unwrap().take();
        if let Some((delivery, diagnosis)) = settled {
            delivery.mark_archived(&diagnosis).await?;
        }
        self.kept.get(key).await
    }
}
#[async_trait::async_trait]
impl ObjectTransport for Blobs {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        self.answer()?;
        self.kept.put(key, bytes, condition).await
    }
    async fn put_file(&self, key: &str, path: &Path, bytes: u64) -> Result<ObjectWrite> {
        self.answer()?;
        self.kept.put_file(key, path, bytes).await
    }
}

/// The queue of a volume that is lost later, and the archive that stays.
struct Before {
    root: tempfile::TempDir,
    blobs: Blobs,
    contract: Contract,
    store: ObjectRecoveryStore,
    owner: Fence,
    outbox: Outbox,
}
impl Before {
    async fn new() -> Self {
        let (root, blobs) = (tempfile::tempdir().unwrap(), Blobs::default());
        let contract = Contract::new("pipeline".into(), "alpha".into(), "file:test".into(), digest(b"schema")).unwrap();
        let store = ObjectRecoveryStore::create(Arc::new(blobs.clone()), contract.clone()).await.unwrap();
        let owner = store.acquire().await.unwrap();
        let mut outbox = queue(root.path(), "lost", OutboxLimits::default(), &store).await;
        outbox.begin_remote_epoch(&owner, 0).await.unwrap();
        Self { root, blobs, contract, store, owner, outbox }
    }
    /// The archive has it, and no diagnosis of it.
    async fn sample(&mut self, minute: u32) -> CommittedRange {
        let (source, rows) = crate::capture_fixtures::activity::activity_evidence_cases().remove(0);
        self.sampled(minute, source, rows).await
    }
    /// Nobody used the database.
    async fn empty_sample(&mut self, minute: u32) -> CommittedRange {
        let (mut source, _) = crate::capture_fixtures::activity::activity_evidence_cases().remove(0);
        let coverage = StateSourceCoverage::collected(source.source.clone(), 0);
        let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!("no activity") };
        (snapshot.native_rows, snapshot.observations, snapshot.coverage) = (0, 0, coverage);
        self.sampled(minute, source, vec![]).await
    }
    async fn sampled(
        &mut self,
        minute: u32,
        mut source: CollectionDescription,
        rows: Vec<TelemetryRecord>,
    ) -> CommittedRange {
        let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!("no activity") };
        for at in [&mut snapshot.observed_from, &mut snapshot.at, &mut snapshot.observed_until] {
            *at = format!("2020-01-01T12:{minute:02}:00Z");
        }
        let sample = capture_frame(&mut self.outbox, NativeFrame { source, rows }).await.capture;
        self.archive(&sample).await
    }
    async fn archive(&self, capture: &CaptureIdentity) -> CommittedRange {
        archive(&self.store, &self.owner, &self.outbox, capture, &self.contract).await
    }
    async fn commit(&self, queue: &OutboxDelivery, capture: &str) -> CommittedRange {
        let prepared = queue.prepare(capture, self.contract.clone(), vec![]).await.unwrap();
        let head = self.store.checkpoint_head().await.unwrap();
        stage_and_commit(&self.store, &self.owner, head.as_deref(), &prepared).await.unwrap()
    }
    /// A new volume. The next owner restores into it.
    async fn replacement(&self, name: &str, limits: OutboxLimits) -> Outbox {
        queue(self.root.path(), name, limits, &self.store).await
    }
    async fn undiagnosed(&self) -> usize {
        self.store.pending_diagnostic_inputs(None, RESTORE_PAGE_ROWS).await.unwrap().ranges.len()
    }
}

async fn queue(root: &Path, name: &str, limits: OutboxLimits, store: &ObjectRecoveryStore) -> Outbox {
    let mut outbox = Outbox::create_remote(test_capture_admission(), &root.join(name), limits, store.id()).unwrap();
    outbox.recover().await.unwrap();
    outbox
}
fn policies() -> DiagnosticPolicies {
    DiagnosticPolicies::from_inventory(&inventory(), "alpha").unwrap()
}
async fn used(outbox: &Outbox) -> u64 {
    outbox.status(1, None).await.unwrap().charged_bytes
}
async fn plan(outbox: &Outbox, store: &ObjectRecoveryStore) -> Restoration {
    Restoration::plan(outbox, store, &CancellationToken::new()).await.unwrap()
}
async fn advance(restoration: &mut Restoration, outbox: &mut Outbox, store: &ObjectRecoveryStore) -> Result<()> {
    restoration.advance(outbox, store, &CancellationToken::new()).await
}
async fn states(outbox: &Outbox, samples: &[&CommittedRange]) -> Vec<DiagnosticInputState> {
    let mut states = vec![];
    for sample in samples {
        let sample = capture_reference(sample.manifest()).unwrap();
        states.push(outbox.diagnostic_input_state(&sample, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap());
    }
    states
}
fn problem(error: Error) -> Option<ErrorDetail> {
    error.detail
}

#[tokio::test]
async fn a_queue_that_still_has_its_samples_takes_a_copy_only_of_a_damaged_one() {
    use DiagnosticInputState::{Consumed, Pending};
    let mut before = Before::new().await;
    let done = before.sample(0).await;
    drain_pending(&mut before.outbox, &policies(), &CancellationToken::new(), Some(&before.store)).await.unwrap();
    let (intact, damaged) = (before.sample(1).await, before.sample(2).await);
    let held = used(&before.outbox).await;
    let mut restoration = plan(&before.outbox, &before.store).await;
    advance(&mut restoration, &mut before.outbox, &before.store).await.unwrap();
    assert!(restoration.is_finished());
    assert_eq!(before.undiagnosed().await, 3, "the archive has no diagnosis of any");
    assert_eq!(states(&before.outbox, &[&done, &intact, &damaged]).await, [Consumed, Pending, Pending]);
    assert_eq!(used(&before.outbox).await, held);

    let id = &damaged.manifest().capture.observation_id;
    let files = before.root.path().join("lost/captures").join(id);
    for file in std::fs::read_dir(&files).unwrap() {
        std::fs::write(file.unwrap().path(), b"damaged").unwrap();
    }
    let read = before.outbox.diagnostic_input(id, DIAGNOSTIC_CONTROLLER_VERSION).await;
    assert!(read.is_err(), "nothing here can read it");
    let mut copied = 0;
    for _ in 0..2 {
        let mut restoration = plan(&before.outbox, &before.store).await;
        advance(&mut restoration, &mut before.outbox, &before.store).await.unwrap();
        let read = before.outbox.diagnostic_input(id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
        assert!(!read.rows.is_empty());
        let now = used(&before.outbox).await;
        assert!(now > held && (copied == 0 || now == copied), "one copy, and only of this sample");
        copied = now;
    }
}

/// An earlier diagnosis asked for its rows, and nobody has diagnosed the sample itself.
#[tokio::test]
async fn a_sample_that_is_here_as_evidence_only_comes_back_as_work() {
    let mut before = Before::new().await;
    let sample = before.sample(0).await;
    let mut outbox = before.replacement("next", OutboxLimits::default()).await;
    let evidence = load_diagnostic_input(&before.store, &sample.manifest().range_id).await.unwrap();
    outbox.cache_diagnostic_evidence("fixture", evidence).await.unwrap();
    assert_eq!(states(&outbox, &[&sample]).await, [DiagnosticInputState::EvidenceOnly]);
    let mut restoration = plan(&outbox, &before.store).await;
    advance(&mut restoration, &mut outbox, &before.store).await.unwrap();
    assert_eq!(states(&outbox, &[&sample]).await, [DiagnosticInputState::Pending]);
}

/// Delivery runs beside the restoration, and every diagnosis that the archive has clears what it was made from.
#[tokio::test]
async fn a_diagnosis_that_reaches_the_archive_meanwhile_costs_no_sample_its_place() {
    use DiagnosticInputState::{Consumed, Missing, Pending};
    let mut before = Before::new().await;
    let samples = [before.empty_sample(0).await, before.empty_sample(1).await, before.empty_sample(2).await];
    let [first, second, late] = samples.each_ref();
    let mut outbox = before.replacement("next", OutboxLimits::default()).await;
    let high_sequence = plan(&outbox, &before.store).await.high_sequence;
    for sample in [first, second] {
        recovery::restore_original(&mut outbox, &before.store, sample.manifest()).await.unwrap();
    }
    outbox.begin_diagnostic_epoch(&before.owner, high_sequence).await.unwrap();
    drain_pending(&mut outbox, &policies(), &CancellationToken::new(), Some(&before.store)).await.unwrap();
    let delivery = outbox.delivery();
    let [older, _] = &delivery.next_archive(10).await.unwrap()[..] else { panic!("two diagnoses") };
    let older = before.commit(&delivery, older).await;
    assert_eq!(states(&outbox, &[first, second, late]).await, [Consumed, Consumed, Missing]);

    let recovered = load_diagnostic_input(&before.store, &late.manifest().range_id).await.unwrap();
    *before.blobs.settles.lock().unwrap() = Some((delivery, older));
    outbox.restore_diagnostic_input("fixture", recovered, &before.store).await.unwrap();
    assert!(before.blobs.settles.lock().unwrap().is_none());
    assert_eq!(states(&outbox, &[first, late]).await, [Missing, Pending], "the first was cleared while it was asked");
}

/// What the service does from the first turn of delivery on.
async fn finish(
    before: &Before,
    outbox: &mut Outbox,
    restoration: &mut Restoration,
    (has_fleet, max_work): (bool, Option<u32>),
    cancellation: &CancellationToken,
) -> Result<()> {
    finish_pending(outbox, restoration, &policies(), &before.store, has_fleet, max_work, cancellation).await
}

#[tokio::test(start_paused = true)]
async fn a_service_waits_for_an_archive_that_went_away_and_finite_work_reports_it() {
    let mut before = Before::new().await;
    let sample = before.sample(0).await;
    let mut outbox = before.replacement("next", OutboxLimits::default()).await;
    let mut restoration = plan(&outbox, &before.store).await;
    outbox.begin_diagnostic_epoch(&before.owner, restoration.high_sequence).await.unwrap();
    before.blobs.silent.store(true, Ordering::SeqCst);
    let ended = CancellationToken::new();
    let finite = finish(&before, &mut outbox, &mut restoration, (true, Some(1)), &ended).await.unwrap_err();
    assert_eq!(problem(finite), Some(ErrorDetail::Delivery(DeliveryProblem::Transport)));
    let service = finish(&before, &mut outbox, &mut restoration, (true, None), &ended);
    let returns = async {
        tokio::time::sleep(ANALYZE_AGAIN_AFTER * 5).await;
        before.blobs.silent.store(false, Ordering::SeqCst);
    };
    tokio::join!(service, returns).0.unwrap();
    assert_eq!(states(&outbox, &[&sample]).await, [DiagnosticInputState::Consumed]);
}
