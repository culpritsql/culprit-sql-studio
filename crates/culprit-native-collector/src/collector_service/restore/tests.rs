//! A queue takes back what it has room for, and the rest when delivery has made room.
use super::super::startup_tests::{NativeFrame, archive, capture_frame, inventory};
use super::*;
use crate::collector::delivery::object_store::NativeRecovery;
use crate::collector::{
    capture::test_capture_admission,
    delivery::{
        diagnostic_recovery::load_diagnostic_input, object_store::memory_fixture::MemoryBlobs,
        recovery::stage_and_commit,
    },
    outbox::{DiagnosticInputState, OutboxDelivery},
};
use culprit_collector_host::outbox::{records::diagnostics::MAX_CHECKPOINT_BYTES, room::DIAGNOSIS};
use culprit_core::{evidence::CommittedRange, telemetry::*};
use culprit_evidence::delivery::heads::capture_reference;
use culprit_evidence::delivery::object_store::transport::{
    FileUpload, ObjectRead, ObjectReadTransport, ObjectTransport, ObjectWrite, WriteCondition,
};
use culprit_model::{
    CaptureIdentity, Error, ErrorDetail, coverage::StateSourceCoverage, error_detail::OutboxProblem, plan::digest,
};
use culprit_protocol::{DiagnosisRefusal, OutboxLimits};
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};
use tokio::time::{Instant, timeout};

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
    async fn put_file(&self, key: &str, upload: FileUpload) -> Result<ObjectWrite> {
        self.answer()?;
        self.kept.put_file(key, upload).await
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
        let store = ObjectRecoveryStore::create(NativeRecovery::fixture(), Arc::new(blobs.clone()), contract.clone())
            .await
            .unwrap();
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
    async fn analyze(&mut self) {
        drain_pending(&mut self.outbox, &policies(), &CancellationToken::new(), Some(&self.store)).await.unwrap();
    }
    async fn diagnose(&mut self) {
        self.analyze().await;
        self.deliver(&self.outbox.delivery()).await;
    }
    /// The archive gets everything that is ready.
    async fn deliver(&self, queue: &OutboxDelivery) {
        for waiting in queue.next_archive(100).await.unwrap() {
            queue.mark_archived(&self.commit(queue, &waiting).await).await.unwrap();
        }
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
    /// Nothing can read its files any more.
    fn damage(&self, sample: &CommittedRange) {
        let files = self.root.path().join("lost/captures").join(&sample.manifest().capture.observation_id);
        for file in std::fs::read_dir(&files).unwrap() {
            std::fs::write(file.unwrap().path(), b"damaged").unwrap();
        }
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
fn up_to(max_bytes: u64) -> OutboxLimits {
    OutboxLimits { max_bytes, ..OutboxLimits::default() }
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

/// For everything that the archive gives back, and one diagnosis.
async fn needed(before: &Before) -> u64 {
    let mut roomy = before.replacement("roomy", OutboxLimits::default()).await;
    let mut restoration = plan(&roomy, &before.store).await;
    advance(&mut restoration, &mut roomy, &before.store).await.unwrap();
    assert!(restoration.is_finished());
    DIAGNOSIS.bytes + used(&roomy).await
}
/// The second sample would leave the first no room for the checkpoint that its diagnosis writes.
async fn too_small_for_the_second(before: &Before) -> OutboxLimits {
    up_to(needed(before).await + MAX_CHECKPOINT_BYTES as u64 - 1)
}

#[tokio::test]
async fn a_full_queue_goes_on_with_the_sample_that_it_had_no_room_for() {
    use DiagnosticInputState::{Missing, Pending};
    let mut before = Before::new().await;
    before.sample(0).await;
    before.diagnose().await;
    let (first, second) = (before.sample(1).await, before.sample(2).await);
    let tight = too_small_for_the_second(&before).await;
    let mut outbox = before.replacement("tight", tight).await;
    let mut restoration = plan(&outbox, &before.store).await;
    for _ in 0..2 {
        let refused = advance(&mut restoration, &mut outbox, &before.store).await.unwrap_err();
        assert_eq!(problem(refused), Some(ErrorDetail::Outbox(OutboxProblem::BytesFull)));
        assert_eq!(states(&outbox, &[&first, &second]).await, [Pending, Missing]);
        assert!(!restoration.is_finished());
        let heads = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
        assert_eq!(heads.checkpoints.len(), 1, "the last diagnosis comes before every sample");
    }
    outbox.set_limits(&OutboxLimits::default()).await.unwrap();
    advance(&mut restoration, &mut outbox, &before.store).await.unwrap();
    assert_eq!(states(&outbox, &[&first, &second]).await, [Pending, Pending]);
    assert!(restoration.is_finished());
}

/// It stays in the archive for a queue with higher limits.
#[tokio::test]
async fn a_sample_that_no_empty_queue_has_room_for_is_named_once_and_stops_no_other() {
    use DiagnosticInputState::{Missing, Pending};
    let mut before = Before::new().await;
    let large = before.sample(0).await;
    let needed = needed(&before).await;
    let small = before.empty_sample(1).await;
    let mut outbox = before.replacement("tight", up_to(needed - 1)).await;
    let mut restoration = plan(&outbox, &before.store).await;
    advance(&mut restoration, &mut outbox, &before.store).await.unwrap();
    assert!(restoration.is_finished());
    assert_eq!(states(&outbox, &[&large, &small]).await, [Missing, Pending]);
    let name = large.manifest().source.target.name().to_owned();
    let expected = [((name, DiagnosisRefusal::HistoryMissing), 1)].into();
    assert_eq!(outbox.delivery().newest_refusals(), expected);
    assert_eq!(before.undiagnosed().await, 2);
}

#[tokio::test]
async fn a_queue_that_still_has_its_samples_takes_a_copy_only_of_a_damaged_one() {
    use DiagnosticInputState::{Consumed, Pending};
    let mut before = Before::new().await;
    let done = before.sample(0).await;
    before.analyze().await;
    let (intact, damaged) = (before.sample(1).await, before.sample(2).await);
    let held = used(&before.outbox).await;
    let mut restoration = plan(&before.outbox, &before.store).await;
    advance(&mut restoration, &mut before.outbox, &before.store).await.unwrap();
    assert!(restoration.is_finished());
    assert_eq!(before.undiagnosed().await, 3, "the archive has no diagnosis of any");
    assert_eq!(states(&before.outbox, &[&done, &intact, &damaged]).await, [Consumed, Pending, Pending]);
    assert_eq!(used(&before.outbox).await, held);

    let id = &damaged.manifest().capture.observation_id;
    before.damage(&damaged);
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

/// Otherwise an incident would begin with the new sample.
#[tokio::test]
async fn a_new_sample_waits_for_what_only_the_archive_has_of_its_database() {
    use DiagnosticInputState::{Consumed, Pending};
    for has_diagnosis in [true, false] {
        let mut before = Before::new().await;
        before.sample(0).await;
        if has_diagnosis {
            before.diagnose().await;
        }
        before.outbox = before.replacement("next", OutboxLimits::default()).await;
        let mut restoration = plan(&before.outbox, &before.store).await;
        before.outbox.begin_remote_epoch(&before.owner, restoration.high_sequence).await.unwrap();
        let new = before.sample(1).await;
        before.analyze().await;
        assert_eq!(states(&before.outbox, &[&new]).await, [Pending], "with a diagnosis: {has_diagnosis}");
        assert_eq!(before.outbox.returning().databases(), 1);

        advance(&mut restoration, &mut before.outbox, &before.store).await.unwrap();
        assert!(restoration.is_finished());
        assert_eq!(before.outbox.returning().databases(), 0);
        before.analyze().await;
        assert_eq!(states(&before.outbox, &[&new]).await, [Consumed]);
        assert!(before.outbox.delivery().newest_refusals().is_empty(), "the older one came first");
    }
}

#[tokio::test]
async fn an_older_sample_goes_before_the_copy_of_a_damaged_one_and_a_newer_one_after_it() {
    use DiagnosticInputState::{Consumed, Pending};
    let mut before = Before::new().await;
    let samples = [before.sample(0).await, before.sample(1).await, before.sample(2).await];
    before.damage(&samples[1]);
    let mut restoration = plan(&before.outbox, &before.store).await;
    before.analyze().await;
    assert_eq!(states(&before.outbox, &samples.each_ref()).await, [Consumed, Pending, Pending]);
    advance(&mut restoration, &mut before.outbox, &before.store).await.unwrap();
    before.analyze().await;
    assert_eq!(states(&before.outbox, &samples.each_ref()).await, [Consumed, Consumed, Consumed]);
    assert!(before.outbox.delivery().newest_refusals().is_empty());
}

#[tokio::test]
async fn a_diagnosis_comes_back_only_if_the_archive_has_a_later_one() {
    let mut before = Before::new().await;
    before.sample(0).await;
    before.diagnose().await;
    let mut older = before.replacement("older", OutboxLimits::default()).await;
    let mut restoration = plan(&older, &before.store).await;
    assert!(!restoration.is_finished());
    advance(&mut restoration, &mut older, &before.store).await.unwrap();
    assert!(plan(&older, &before.store).await.is_finished(), "it is the same one");

    let second = before.sample(1).await;
    before.analyze().await;
    assert!(plan(&before.outbox, &before.store).await.is_finished(), "the archive has only the first");
    before.deliver(&before.outbox.delivery()).await;
    let mut restoration = plan(&older, &before.store).await;
    assert!(!restoration.is_finished());
    advance(&mut restoration, &mut older, &before.store).await.unwrap();
    let heads = older.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
    assert_eq!(heads.checkpoints.len(), 1);
    assert_eq!(states(&older, &[&second]).await, [DiagnosticInputState::Missing], "nobody has to analyze it again");
}

/// Nobody planned for this failure. Before, the process ended with it and began with the same sample again.
#[tokio::test]
async fn a_sample_that_always_fails_costs_only_itself_over_two_restarts() {
    use DiagnosticInputState::{Missing, Pending};
    let mut before = Before::new().await;
    let (broken, other) = (before.sample(0).await, before.sample(1).await);
    let mut outbox = before.replacement("next", OutboxLimits::default()).await;
    let id = &broken.manifest().capture.observation_id;
    let damage = format!(
        "CREATE TRIGGER broken BEFORE INSERT ON diagnostic_inputs WHEN new.observation_id='{id}'
         BEGIN SELECT RAISE(ABORT,'nobody planned for this'); END"
    );
    let break_it = move |files: &mut crate::collector::outbox::Files| {
        files.journal.test_conn().execute_batch(&damage).unwrap();
        Ok(())
    };
    outbox.files.run(|| break_it).await.unwrap();
    for start in 0..3 {
        if start > 0 {
            drop(outbox);
            let path = before.root.path().join("next");
            outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
            outbox.recover().await.unwrap();
        }
        let mut restoration = plan(&outbox, &before.store).await;
        advance(&mut restoration, &mut outbox, &before.store).await.unwrap();
        let failing = outbox.records().failing();
        let now = culprit_collector::clock::now().timestamp_millis();
        let names = failing.resting(Stage::Restore, now).map(|(piece, why)| (piece, why.failures)).collect::<Vec<_>>();
        if start < 2 {
            assert_eq!(names, [(id.as_str(), 1)], "it rests, also after a restart");
            assert_eq!(states(&outbox, &[&broken, &other]).await, [Missing, Missing]);
            assert!(!restoration.is_finished());
        }
        if start == 1 {
            crate::collector::outbox::pass(Duration::from_secs(60)).await;
        }
        if start == 2 {
            assert_eq!((names.len(), failing.given_up_in_all(Stage::Restore)), (0, 1));
            assert_eq!(states(&outbox, &[&broken, &other]).await, [Missing, Pending], "the archive still has it");
            assert!(restoration.is_finished());
        }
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
    let mut restoration = plan(&outbox, &before.store).await;
    restoration.samples.truncate(2);
    advance(&mut restoration, &mut outbox, &before.store).await.unwrap();
    outbox.begin_diagnostic_epoch(&before.owner, restoration.high_sequence).await.unwrap();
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

/// What a run does that no reads follow, or that begins with everything.
async fn finish(
    before: &Before,
    outbox: &mut Outbox,
    restoration: &mut Restoration,
    (has_fleet, max_work): (bool, Option<u32>),
    cancellation: &CancellationToken,
) -> Result<()> {
    let ended =
        finish_pending(outbox, restoration, &policies(), &before.store, has_fleet, max_work, cancellation).await;
    ended.map_err(Error::from)
}

#[tokio::test(start_paused = true)]
async fn delivery_makes_the_room_for_the_rest_and_a_fleet_takes_over_from_there() {
    for has_fleet in [true, false] {
        let mut before = Before::new().await;
        before.sample(0).await;
        before.sample(1).await;
        let tight = too_small_for_the_second(&before).await;
        let mut outbox = before.replacement("tight", tight).await;
        let mut restoration = plan(&outbox, &before.store).await;
        outbox.begin_diagnostic_epoch(&before.owner, restoration.high_sequence).await.unwrap();
        let (delivery, ended, start) = (outbox.delivery(), CancellationToken::new(), Instant::now());
        let deliver = async {
            while !delivery.next_archive(1).await.unwrap().is_empty() || before.undiagnosed().await > 0 {
                before.deliver(&delivery).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            std::future::pending::<()>().await
        };
        let work = finish(&before, &mut outbox, &mut restoration, (has_fleet, None), &ended);
        let result = tokio::select! {
            result = timeout(ANALYZE_AGAIN_AFTER * 3, work) => result,
            () = deliver => unreachable!(),
        };
        match result {
            Ok(result) => {
                assert!(has_fleet, "nothing else would return to a diagnosis");
                result.unwrap();
                assert!(start.elapsed() < ANALYZE_AGAIN_AFTER, "it hears about the room");
            }
            Err(_) => assert!(!has_fleet),
        }
        assert!(restoration.is_finished());
        before.deliver(&delivery).await;
        assert_eq!(before.undiagnosed().await, usize::from(has_fleet), "a fleet makes the last one between its polls");
        ended.cancel();
        let stopped = finish(&before, &mut outbox, &mut restoration, (false, None), &ended);
        timeout(Duration::from_secs(1), stopped).await.expect("it stops with the service").unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_service_reads_beside_an_archive_that_went_away_and_finite_work_reports_it() {
    use DiagnosticInputState::{Missing, Pending};
    let mut before = Before::new().await;
    let sample = before.sample(0).await;
    let mut outbox = before.replacement("next", OutboxLimits::default()).await;
    let mut restoration = plan(&outbox, &before.store).await;
    outbox.begin_diagnostic_epoch(&before.owner, restoration.high_sequence).await.unwrap();
    before.blobs.silent.store(true, Ordering::SeqCst);
    let ended = CancellationToken::new();
    let finite = finish(&before, &mut outbox, &mut restoration, (true, Some(1)), &ended).await.unwrap_err();
    assert_eq!(problem(finite), Some(ErrorDetail::Delivery(DeliveryProblem::Transport)));

    let back = async {
        tokio::time::sleep(ASK_AGAIN_AFTER * 5).await;
        assert_eq!(states(&outbox, &[&sample]).await, [Missing]);
        before.blobs.silent.store(false, Ordering::SeqCst);
        // The service asks at the moment at which this looks for the first time, so that can be too early.
        let restored = async {
            while states(&outbox, &[&sample]).await != [Pending] {
                tokio::time::sleep(ASK_AGAIN_AFTER).await;
            }
        };
        timeout(ASK_AGAIN_AFTER * 100, restored).await.expect("it asks again by itself");
        assert!(!ended.is_cancelled(), "the reads go on");
        ended.cancel();
    };
    let service = bring_back(outbox.beside(), &mut restoration, &before.store, &ended);
    tokio::join!(service, back).0.map_err(Error::from).unwrap();
    assert!(restoration.is_finished());
}
