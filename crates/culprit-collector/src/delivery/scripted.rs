//! A recovery store, a warehouse and a local queue whose timing the test decides.
use super::{
    archive_driver::ArchiveProgress,
    driver::DeliveryPolicy,
    evidence::PreparedRange,
    journal::{DeliveryJournal, HydrationPriority},
    recovery::*,
    sink::{DeliveryAttempt, Publication, PublishedRange, Submission, TelemetrySink, VerifiedRange},
    worker::{DeliveryJournals, DeliveryWorker},
};
use async_trait::async_trait;
use culprit_evidence::{
    analytical::{
        catalog::PhysicalCatalog,
        test_support::{FixtureDomain, FixtureRecovery, JsonProjection},
    },
    delivery::{
        contract::Contract,
        heads::DiagnosticHeadPage,
        mutations::{CommitReceipt, Fence, RecoveryWrite, StagedBatch},
        originals::OriginalHistoryLookup,
        pending::PendingRanges,
        receipts::ReceiptPage,
        recovery::*,
    },
};
use culprit_model::{CaptureIdentity, Result, error::NamedRule, error_detail::DeliveryProblem, plan::digest};
use culprit_protocol::{ArchiveOutbox, ArchivedCapture, CapturedRange, DiagnosticCaptureRef};
use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
};
use tokio_util::sync::CancellationToken;

pub type Manifest = RangeManifest<FixtureDomain>;

/// The manifests of captures `from..=to`, in the order in which they were taken.
pub fn captures(sequences: std::ops::RangeInclusive<u32>) -> Vec<Manifest> {
    let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
    sequences
        .map(|sequence| FixtureRecovery::with_sequence("file:warehouse", &catalog, sequence).unwrap().manifest)
        .collect()
}

pub fn contract() -> Contract {
    captures(1..=1).remove(0).contract
}

pub struct ScriptedStore {
    /// How often a manifest was opened.
    pub opened: AtomicUsize,
    id: String,
    saved: Mutex<Saved>,
}
#[derive(Default)]
struct Saved {
    ranges: BTreeMap<String, Manifest>,
    pending: PendingRanges,
    head: Option<String>,
    order: u64,
}
impl ScriptedStore {
    pub fn new() -> Self {
        Self { opened: AtomicUsize::new(0), id: digest(b"scripted store"), saved: Mutex::default() }
    }
    pub fn fence(&self) -> Fence {
        Fence::issued(1, "owner".into(), self.id.clone()).unwrap()
    }
    /// Commits as another process would, so nothing tells this one.
    pub fn commit_elsewhere(&self, manifest: &Manifest) {
        self.saved.lock().unwrap().append(manifest);
    }
}
impl Saved {
    fn append(&mut self, manifest: &Manifest) {
        self.order += 1;
        self.pending.insert(self.order, &manifest.range_id).unwrap();
        self.head = Some(manifest.range_id.clone());
        self.ranges.insert(manifest.range_id.clone(), manifest.clone());
    }
}
#[async_trait]
impl RecoveryRead<FixtureDomain> for ScriptedStore {
    fn id(&self) -> &str {
        &self.id
    }
    async fn load(&self, range_id: &str) -> Result<Manifest> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        let saved = self.saved.lock().unwrap();
        saved.ranges.get(range_id).cloned().ok_or_else(|| DeliveryProblem::NotReady.error())
    }
    async fn capture_manifest(&self, _: &CaptureIdentity) -> Result<Manifest> {
        unreachable!()
    }
    async fn open_object(&self, _: &PayloadObject) -> Result<RecoveryReader> {
        unreachable!()
    }
}
#[async_trait]
impl RecoveryWrite<FixtureDomain> for ScriptedStore {
    async fn stage(&self, batch: &PayloadObject, _: &Path) -> Result<StagedBatch> {
        Ok(StagedBatch {
            store_id: self.id.clone(),
            object: batch.object.clone(),
            sha256: batch.sha256.clone(),
            bytes: batch.bytes,
        })
    }
    async fn commit(
        &self,
        _: &Fence,
        expected_head: Option<&str>,
        manifest: &Manifest,
        _: &[StagedBatch],
    ) -> Result<CommitReceipt> {
        let mut saved = self.saved.lock().unwrap();
        if saved.head.as_deref() != expected_head {
            return Err(DeliveryProblem::Conflict.error());
        }
        saved.append(manifest);
        Ok(CommitReceipt {
            store_id: self.id.clone(),
            manifest_digest: manifest.digest()?,
            head: manifest.range_id.clone(),
        })
    }
}
#[async_trait]
impl RecoveryStore<FixtureDomain> for ScriptedStore {
    async fn checkpoint_head(&self) -> Result<Option<String>> {
        Ok(self.saved.lock().unwrap().head.clone())
    }
    async fn captured_range(&self, _: &CapturedRange) -> Result<Option<CaptureIdentity>> {
        unreachable!()
    }
    async fn recover(&self, _: Option<&str>, _: u32) -> Result<RecoveryPage<FixtureDomain>> {
        unreachable!()
    }
    async fn pending_ranges(&self, cursor: Option<&str>, limit: u32, order: RecoveryOrder) -> Result<PendingPage> {
        let saved = self.saved.lock().unwrap();
        let (range_ids, next_cursor) = saved.pending.page(cursor, limit, &self.id, saved.order, order)?;
        Ok(PendingPage { range_ids, next_cursor })
    }
    async fn pending_diagnostic_inputs(&self, _: Option<&str>, _: u32) -> Result<RecoveryPage<FixtureDomain>> {
        unreachable!()
    }
    async fn diagnostic_input_pending(&self, _: &DiagnosticCaptureRef, _: u32) -> Result<bool> {
        unreachable!()
    }
    async fn retire(&self, _: &Fence, publication: &PublishedRange) -> Result<()> {
        self.saved.lock().unwrap().pending.retire(&publication.receipt().range_id);
        Ok(())
    }
    async fn diagnostic_heads(&self, _: Option<&str>, _: u32) -> Result<DiagnosticHeadPage> {
        unreachable!()
    }
    async fn diagnostic_original_groups(&self, _: &[String]) -> Result<OriginalHistoryLookup> {
        unreachable!()
    }
}

/// The captures that wait on this machine for the archive.
#[derive(Clone)]
pub struct ScriptedOutbox {
    store_id: String,
    waiting: Arc<Mutex<VecDeque<Manifest>>>,
}
impl ScriptedOutbox {
    pub fn new(store: &ScriptedStore) -> Self {
        Self { store_id: store.id.clone(), waiting: Arc::default() }
    }
    pub fn finish(&self, captures: impl IntoIterator<Item = Manifest>) {
        self.waiting.lock().unwrap().extend(captures);
    }
    pub fn is_empty(&self) -> bool {
        self.waiting.lock().unwrap().is_empty()
    }
}
#[async_trait]
impl ArchiveOutbox<Contract, PreparedRange<FixtureDomain>, CommittedRange<FixtureDomain>> for ScriptedOutbox {
    fn recovery_store_id(&self) -> Option<&str> {
        Some(&self.store_id)
    }
    async fn next_archive(&self) -> Result<Option<String>> {
        Ok(self.waiting.lock().unwrap().front().map(|manifest| manifest.capture.observation_id.clone()))
    }
    async fn prepare_archive(&self, observation: &str, _: Contract) -> Result<PreparedRange<FixtureDomain>> {
        let next = self.waiting.lock().unwrap().front().cloned().unwrap();
        assert_eq!(next.capture.observation_id, observation);
        Ok(PreparedRange::for_fixture(next, "captures".into()))
    }
    async fn mark_archived(&self, range: &CommittedRange<FixtureDomain>) -> Result<()> {
        let archived = self.waiting.lock().unwrap().pop_front().unwrap();
        assert_eq!(&archived, range.manifest());
        Ok(())
    }
    async fn quarantine_archive(&self, _: &str, _: Option<NamedRule>) -> Result<()> {
        unreachable!()
    }
    async fn next_eviction(&self) -> Result<Option<ArchivedCapture>> {
        Ok(None)
    }
    async fn evict(&self, _: &CommittedRange<FixtureDomain>) -> Result<bool> {
        unreachable!()
    }
}

/// Shows rows and markers only `arrival_ms` after they were sent.
pub struct ScriptedWarehouse {
    pub now: AtomicI64,
    arrival_ms: i64,
    sent: Mutex<BTreeMap<String, Vec<i64>>>,
    marked: Mutex<BTreeMap<String, i64>>,
}
impl ScriptedWarehouse {
    pub fn arriving_after(arrival_ms: i64) -> Self {
        Self { now: AtomicI64::new(0), arrival_ms, sent: Mutex::default(), marked: Mutex::default() }
    }
    /// Each time this range's rows were sent.
    pub fn sent(&self, range_id: &str) -> Vec<i64> {
        self.sent.lock().unwrap().get(range_id).cloned().unwrap_or_default()
    }
    fn arrived(&self, sent_at: Option<i64>) -> bool {
        sent_at.is_some_and(|at| at + self.arrival_ms <= self.now.load(Ordering::SeqCst))
    }
}
#[async_trait]
impl TelemetrySink<FixtureDomain> for ScriptedWarehouse {
    async fn validate_contract(&self, _: &Contract) -> Result<()> {
        Ok(())
    }
    async fn dispatch(
        &self,
        range: &CommittedRange<FixtureDomain>,
        _: &DeliveryAttempt,
        _: &str,
    ) -> Result<Submission> {
        let now = self.now.load(Ordering::SeqCst);
        self.sent.lock().unwrap().entry(range.manifest().range_id.clone()).or_default().push(now);
        Ok(Submission::Accepted)
    }
    async fn receipts(&self, range: &CommittedRange<FixtureDomain>, _: Option<&str>, _: u32) -> Result<ReceiptPage> {
        let first = self.sent(&range.manifest().range_id).first().copied();
        let rows = if self.arrived(first) { range.manifest().expected_receipts().cloned().collect() } else { vec![] };
        Ok(ReceiptPage { rows, next_cursor: None, complete: true })
    }
    async fn publish(&self, range: &VerifiedRange<FixtureDomain>, _: &DeliveryAttempt) -> Result<Publication> {
        let range = range.committed();
        let now = self.now.load(Ordering::SeqCst);
        self.marked.lock().unwrap().entry(range.manifest().range_id.clone()).or_insert(now);
        Ok(Publication { range_id: range.manifest().range_id.clone(), manifest_digest: range.manifest_digest().into() })
    }
    async fn publication_visible(&self, publication: &Publication, _: &CommittedRange<FixtureDomain>) -> Result<bool> {
        let marked = self.marked.lock().unwrap().get(&publication.range_id).copied();
        Ok(self.arrived(marked))
    }
}

/// The pause between two delivery turns when nothing fails.
pub const TURN_MS: i64 = 250;
pub const NEVER: i64 = i64::MAX / 2;

pub struct Machine {
    archive: DeliveryJournal,
    pub analytical: DeliveryJournal,
}
impl Machine {
    pub fn new(root: &Path) -> Self {
        let create = |name| DeliveryJournal::create(&root.join(name), contract()).unwrap();
        Self { archive: create("archive"), analytical: create("analytical") }
    }
    pub fn restarted(self, root: &Path) -> Self {
        drop(self);
        let open = |name| DeliveryJournal::open(&root.join(name), contract()).unwrap();
        Self { archive: open("archive"), analytical: open("analytical") }
    }
    /// Commits these ranges and puts them in delivery's queue, as an earlier hour would have done.
    pub async fn holds(&self, store: &ScriptedStore, ranges: &[Manifest]) {
        for range in ranges {
            store.commit_elsewhere(range);
            let range = reopen(store, &range.range_id).await.unwrap();
            self.analytical.restore(&range, HydrationPriority::Current, 0).await.unwrap();
        }
    }
    pub async fn wait_until(&self, range: &Manifest, retry_at_ms: i64) {
        let mut entry = self.analytical.load::<FixtureDomain>(&range.range_id).await.unwrap();
        entry.state.retry_at_ms = retry_at_ms;
        self.analytical.save(&mut entry).await.unwrap();
    }
    pub fn worker<'a>(
        &'a mut self,
        outbox: &ScriptedOutbox,
        store: &'a ScriptedStore,
        warehouse: &'a ScriptedWarehouse,
    ) -> DeliveryWorker<'a, FixtureDomain> {
        DeliveryWorker::new(
            outbox.clone(),
            DeliveryJournals { archive: &mut self.archive, analytical: &mut self.analytical },
            store,
            warehouse,
            store.fence(),
            contract(),
            DeliveryPolicy { visibility_timeout_ms: Some(360_000), ..Default::default() },
        )
        .unwrap()
    }
}

/// Commits every finished capture, as the archive loop does between two delivery turns.
pub async fn archive_all(worker: &mut DeliveryWorker<'_, FixtureDomain>, outbox: &ScriptedOutbox, now: i64) {
    while !outbox.is_empty() {
        let progress = worker.archive_turn(now, &CancellationToken::new()).await.unwrap();
        assert!(matches!(progress, ArchiveProgress::Advanced));
    }
}

pub async fn deliver(worker: &mut DeliveryWorker<'_, FixtureDomain>, warehouse: &ScriptedWarehouse, now: i64) {
    warehouse.now.store(now, Ordering::SeqCst);
    worker.delivery_turn(now, &CancellationToken::new()).await.unwrap();
}
