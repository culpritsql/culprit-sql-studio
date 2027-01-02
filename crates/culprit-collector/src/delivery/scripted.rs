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
        answer::check_answer,
        catalog::PhysicalCatalog,
        test_support::{FixtureDomain, FixtureRecovery, JsonProjection},
    },
    delivery::{
        contract::Contract,
        heads::DiagnosticHeadPage,
        mutations::{CommitReceipt, Fence, PreparedCommit, RecoveryWrite, StagedBatch},
        object_store::state::order_key,
        originals::OriginalHistoryLookup,
        pending::PendingRanges,
        receipts::ReceiptPage,
        recovery::*,
        sign_in::SignIn,
    },
};
use culprit_model::{
    CaptureIdentity, Error, ErrorCode, Result,
    error::{FailureClass, HttpFailure, NamedRule},
    error_detail::{DeliveryProblem, OutboxProblem},
    locate_error,
    plan::digest,
};
use culprit_protocol::{ArchiveOutbox, ArchivedCapture, CapturedRange, DiagnosticCaptureRef};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;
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
    /// How long a page of pending ranges is on its way.
    pub page_takes: Duration,
    /// Another collector owns the store now.
    pub replaced: AtomicBool,
    /// Manifests that the store answers for, but can't give back.
    pub lost: BTreeMap<String, DeliveryProblem>,
    /// Commits whose index is gone, by their number.
    pub lost_commits: BTreeSet<u64>,
    /// How often somebody opened a manifest, or looked for one.
    pub opened: AtomicUsize,
    /// What the next commit meets.
    pub next_commit_fails: Mutex<Option<DeliveryProblem>>,
    /// The lists of pending ranges that can't be read, by the end from which they begin.
    pub failing_pages: Vec<(RecoveryOrder, DeliveryProblem)>,
    /// Samples that wait for their diagnosis.
    pub diagnostic_inputs: Vec<Manifest>,
    id: String,
    saved: Mutex<Saved>,
}
#[derive(Default)]
struct Saved {
    ranges: BTreeMap<String, Manifest>,
    /// Every commit in its order.
    range_ids: Vec<String>,
    pending: PendingRanges,
}
impl ScriptedStore {
    pub fn new() -> Self {
        Self {
            page_takes: Duration::ZERO,
            replaced: AtomicBool::new(false),
            lost: BTreeMap::new(),
            lost_commits: BTreeSet::new(),
            opened: AtomicUsize::new(0),
            next_commit_fails: Mutex::default(),
            failing_pages: vec![],
            diagnostic_inputs: vec![],
            id: digest(b"scripted store"),
            saved: Mutex::default(),
        }
    }
    pub fn fence(&self) -> Fence {
        Fence::issued(1, "owner".into(), self.id.clone()).unwrap()
    }
    /// Commits as another process would, so nothing tells this one.
    pub fn commit_elsewhere(&self, manifest: &Manifest) {
        self.saved.lock().unwrap().append(manifest);
    }
    fn receipt(&self, manifest: &Manifest) -> Result<CommitReceipt> {
        Ok(CommitReceipt {
            store_id: self.id.clone(),
            manifest_digest: manifest.digest()?,
            head: manifest.range_id.clone(),
        })
    }
    pub fn commits(&self) -> u64 {
        self.saved.lock().unwrap().order()
    }
}
impl Saved {
    fn order(&self) -> u64 {
        self.range_ids.len() as u64
    }
    fn append(&mut self, manifest: &Manifest) {
        self.range_ids.push(manifest.range_id.clone());
        self.pending.insert(self.order()).unwrap();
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
        if let Some(problem) = self.lost.get(range_id) {
            return Err(culprit_model::locate_error!(problem.error(), "delivery.test.manifest_usable"));
        }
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
    async fn earlier_commit(&self, _: &Fence, manifest: &Manifest) -> Result<Option<CommitReceipt>> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        let known = self.saved.lock().unwrap().ranges.contains_key(&manifest.range_id);
        known.then(|| self.receipt(manifest)).transpose()
    }
    async fn prepare(&self, _: &Manifest, _: &[StagedBatch]) -> Result<()> {
        Ok(())
    }
    async fn commit(
        &self,
        _: &Fence,
        expected_head: Option<&str>,
        range: &PreparedCommit<FixtureDomain>,
    ) -> Result<CommitReceipt> {
        if let Some(problem) = self.next_commit_fails.lock().unwrap().take() {
            return Err(problem.error());
        }
        let mut saved = self.saved.lock().unwrap();
        assert!(!saved.ranges.contains_key(&range.manifest().range_id), "committed twice");
        if saved.range_ids.last().map(String::as_str) != expected_head {
            return Err(DeliveryProblem::Conflict.error());
        }
        saved.append(range.manifest());
        self.receipt(range.manifest())
    }
}
#[async_trait]
impl RecoveryStore<FixtureDomain> for ScriptedStore {
    async fn checkpoint_head(&self) -> Result<Option<String>> {
        Ok(self.saved.lock().unwrap().range_ids.last().cloned())
    }
    async fn captured_range(&self, _: &CapturedRange) -> Result<Option<CaptureIdentity>> {
        unreachable!()
    }
    async fn pending_ranges(&self, cursor: Option<&str>, limit: u32, order: RecoveryOrder) -> Result<PendingPage> {
        if let Some((_, problem)) = self.failing_pages.iter().find(|(failing, _)| *failing == order) {
            return Err(problem.error());
        }
        let page = {
            let saved = self.saved.lock().unwrap();
            let (orders, next_cursor) = saved.pending.page(cursor, limit, &self.id, saved.order(), order)?;
            let (lost, found) = orders.into_iter().partition::<Vec<_>, _>(|order| self.lost_commits.contains(order));
            PendingPage {
                range_ids: found.into_iter().map(|order| saved.range_ids[order as usize - 1].clone()).collect(),
                lost: lost.into_iter().map(order_key).collect(),
                next_cursor,
            }
        };
        pause(self.page_takes).await;
        Ok(page)
    }
    async fn pending_diagnostic_inputs(&self, _: Option<&str>, _: u32) -> Result<RecoveryPage<FixtureDomain>> {
        Ok(RecoveryPage { ranges: self.diagnostic_inputs.clone(), next_cursor: None, high_sequence: 0 })
    }
    async fn diagnostic_input_pending(&self, _: &DiagnosticCaptureRef, _: u32) -> Result<bool> {
        unreachable!()
    }
    async fn retire(&self, _: &Fence, publication: &PublishedRange) -> Result<()> {
        if self.replaced.load(Ordering::SeqCst) {
            return Err(DeliveryProblem::Fenced.error());
        }
        let mut saved = self.saved.lock().unwrap();
        let published = saved.range_ids.iter().position(|id| *id == publication.receipt().range_id).unwrap();
        saved.pending.retire(published as u64 + 1);
        Ok(())
    }
    async fn diagnostic_heads(&self, _: Option<&str>, _: u32) -> Result<DiagnosticHeadPage> {
        Ok(DiagnosticHeadPage { heads: vec![], next_cursor: None, high_sequence: 0 })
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
    /// Captures whose files are damaged, and whether that shows only once the store has them.
    pub damaged: BTreeMap<String, bool>,
    pub quarantined: Arc<Mutex<BTreeMap<String, Option<NamedRule>>>>,
    /// Captures that the warehouse never gets, although the store has them.
    pub set_aside: Arc<Mutex<Vec<String>>>,
    /// Captures that always fail for a reason that nobody planned for.
    pub strange: BTreeSet<String>,
    /// The next acknowledgement is lost, as if the process ended before it.
    pub loses_next_mark: Arc<AtomicBool>,
    writes: Arc<AtomicU64>,
    /// How often the worker has looked for captures.
    pub looks: Arc<AtomicUsize>,
}
impl ScriptedOutbox {
    pub fn new(store: &ScriptedStore) -> Self {
        Self {
            store_id: store.id.clone(),
            waiting: Arc::default(),
            damaged: BTreeMap::new(),
            strange: BTreeSet::new(),
            quarantined: Arc::default(),
            set_aside: Arc::default(),
            loses_next_mark: Arc::default(),
            writes: Arc::default(),
            looks: Arc::default(),
        }
    }
    pub fn finish(&self, captures: impl IntoIterator<Item = Manifest>) {
        self.waiting.lock().unwrap().extend(captures);
        self.writes.fetch_add(1, Ordering::SeqCst);
    }
    pub fn is_empty(&self) -> bool {
        self.waiting.lock().unwrap().is_empty()
    }
    fn check_files(&self, manifest: &Manifest, committed: bool) -> Result<()> {
        let id = &manifest.capture.observation_id;
        if self.damaged.get(id) != Some(&committed) {
            return Ok(());
        }
        let error = culprit_model::locate_error!(OutboxProblem::Integrity.error(), "outbox.test.files_match");
        self.quarantine(id, crate::quarantine::code_rule(&error));
        Err(error)
    }
    fn quarantine(&self, observation: &str, rule: Option<NamedRule>) {
        self.waiting.lock().unwrap().retain(|manifest| manifest.capture.observation_id != observation);
        let before = self.quarantined.lock().unwrap().insert(observation.into(), rule);
        assert!(before.is_none(), "quarantined twice");
    }
}
#[async_trait]
impl ArchiveOutbox<Contract, PreparedRange<FixtureDomain>, CommittedRange<FixtureDomain>> for ScriptedOutbox {
    fn recovery_store_id(&self) -> Option<&str> {
        Some(&self.store_id)
    }
    fn written(&self) -> u64 {
        self.writes.load(Ordering::SeqCst)
    }
    async fn next_archive(&self, limit: u32) -> Result<Vec<String>> {
        self.looks.fetch_add(1, Ordering::SeqCst);
        let waiting = self.waiting.lock().unwrap();
        Ok(waiting.iter().take(limit as usize).map(|manifest| manifest.capture.observation_id.clone()).collect())
    }
    async fn prepare_archive(&self, observation: &str, _: Contract) -> Result<PreparedRange<FixtureDomain>> {
        let is_asked_for = |manifest: &&Manifest| manifest.capture.observation_id == observation;
        let next = self.waiting.lock().unwrap().iter().find(is_asked_for).cloned().unwrap();
        if self.strange.contains(observation) {
            return Err(unplanned());
        }
        self.check_files(&next, false)?;
        Ok(PreparedRange::for_fixture(next, "captures".into()))
    }
    async fn mark_archived(&self, range: &CommittedRange<FixtureDomain>) -> Result<()> {
        if self.loses_next_mark.swap(false, Ordering::SeqCst) {
            return Err(OutboxProblem::Storage.error());
        }
        self.check_files(range.manifest(), true)?;
        let archived = self.waiting.lock().unwrap().pop_front().unwrap();
        assert_eq!(&archived, range.manifest());
        Ok(())
    }
    async fn quarantine_archive(&self, observation: &str, rule: Option<NamedRule>) -> Result<()> {
        self.quarantine(observation, rule);
        Ok(())
    }
    async fn note_set_aside(&self, observation: &str) -> Result<()> {
        self.set_aside.lock().unwrap().push(observation.into());
        Ok(())
    }
    async fn is_quarantined(&self, observation: &str) -> Result<bool> {
        Ok(self.quarantined.lock().unwrap().contains_key(observation))
    }
    async fn next_eviction(&self, _: u32) -> Result<Vec<ArchivedCapture>> {
        Ok(vec![])
    }
    async fn evict(&self, _: &CommittedRange<FixtureDomain>) -> Result<bool> {
        unreachable!()
    }
}

/// As a new line of code could fail: nothing in the collector matches it.
pub fn unplanned() -> Error {
    locate_error!(Error::new(ErrorCode::Internal, "nobody planned for this"), "delivery.test.unplanned")
}

/// Nothing at all for a zero pause, so a test that never waits keeps its clock.
async fn pause(time: Duration) {
    if !time.is_zero() {
        tokio::time::sleep(time).await;
    }
}

/// Shows rows and markers only `arrival_ms` after they were sent. What was sent twice arrives twice.
pub struct ScriptedWarehouse {
    /// Added to the time that the test's clock has moved.
    pub now: AtomicI64,
    /// How long each call takes, and how long it takes for some ranges.
    pub call_takes: Duration,
    pub slow: BTreeMap<String, Duration>,
    /// Ranges whose calls all fail.
    pub refused: BTreeSet<String>,
    /// Ranges whose calls all fail for a reason that nobody planned for.
    pub strange: Mutex<BTreeSet<String>>,
    /// When it refuses every call as one too many, and how many seconds it asks the caller to wait.
    pub busy: Option<(std::ops::Range<Duration>, Option<u32>)>,
    pub refusals: AtomicUsize,
    /// Nobody can sign in to it, so it isn't asked anything.
    pub signed_out: AtomicBool,
    /// The question about its columns stays open until its time limit.
    pub silent: AtomicBool,
    /// Ranges with rows in a table where somebody changed the type of a column.
    pub changed: Mutex<BTreeSet<String>>,
    /// What its tables lack. It refuses to take rows then, without a reason. None means that it doesn't answer the
    /// question.
    pub missing: Mutex<Option<Vec<String>>>,
    /// How often it was asked for rows.
    pub row_reads: AtomicUsize,
    /// It takes in everything that it is sent, and shows none of it before this moment.
    pub stalled_until: i64,
    started: Instant,
    arrival_ms: i64,
    calls: Mutex<Calls>,
    sent: Mutex<BTreeMap<String, Vec<i64>>>,
    marked: Mutex<BTreeMap<String, Vec<i64>>>,
}
#[derive(Default)]
struct Calls {
    open: BTreeSet<String>,
    most: usize,
}
impl ScriptedWarehouse {
    pub fn arriving_after(arrival_ms: i64) -> Self {
        Self {
            now: AtomicI64::new(0),
            call_takes: Duration::ZERO,
            slow: BTreeMap::new(),
            refused: BTreeSet::new(),
            strange: Mutex::default(),
            busy: None,
            refusals: AtomicUsize::new(0),
            signed_out: AtomicBool::new(false),
            silent: AtomicBool::new(false),
            changed: Mutex::default(),
            missing: Mutex::new(Some(vec![])),
            row_reads: AtomicUsize::new(0),
            stalled_until: 0,
            started: Instant::now(),
            arrival_ms,
            calls: Mutex::default(),
            sent: Mutex::default(),
            marked: Mutex::default(),
        }
    }
    /// Each time a transfer of this range's rows began.
    pub fn sent(&self, range_id: &str) -> Vec<i64> {
        self.sent.lock().unwrap().get(range_id).cloned().unwrap_or_default()
    }
    /// When the first marker of this range was sent.
    pub fn marked(&self, range_id: &str) -> Option<i64> {
        self.marked.lock().unwrap().get(range_id)?.first().copied()
    }
    /// How many markers of this range were sent.
    pub fn markers(&self, range_id: &str) -> usize {
        self.marked.lock().unwrap().get(range_id).map_or(0, Vec::len)
    }
    pub fn most_calls_at_once(&self) -> usize {
        self.calls.lock().unwrap().most
    }
    fn clock(&self) -> i64 {
        self.now.load(Ordering::SeqCst) + self.started.elapsed().as_millis() as i64
    }
    fn arrived(&self, sent_at: i64) -> bool {
        self.clock() >= self.stalled_until.max(sent_at + self.arrival_ms)
    }
    fn sign_in(&self) -> Result<()> {
        let refused = || SignIn::Warehouse.failed(Error::new(ErrorCode::AuthFailed, "no token"));
        if self.signed_out.load(Ordering::SeqCst) { Err(refused()) } else { Ok(()) }
    }
    async fn answer(&self, range_id: &str) -> Result<()> {
        self.sign_in()?;
        let _open = Call::open(&self.calls, range_id);
        pause(self.slow.get(range_id).copied().unwrap_or(self.call_takes)).await;
        if let Some((_, retry_after_seconds)) =
            self.busy.as_ref().filter(|(at, _)| at.contains(&self.started.elapsed()))
        {
            self.refusals.fetch_add(1, Ordering::SeqCst);
            let throttled = HttpFailure::Throttled { retry_after_seconds: *retry_after_seconds };
            return Err(DeliveryProblem::Transport.error().with_class(FailureClass::Http(throttled)));
        }
        if self.strange.lock().unwrap().contains(range_id) {
            return Err(unplanned());
        }
        if self.refused.contains(range_id) { Err(DeliveryProblem::Transport.error()) } else { Ok(()) }
    }
}
/// Ends with the call, also when the call is given up.
struct Call<'a>(&'a Mutex<Calls>, &'a str);
impl<'a> Call<'a> {
    fn open(calls: &'a Mutex<Calls>, range_id: &'a str) -> Self {
        let mut open = calls.lock().unwrap();
        assert!(open.open.insert(range_id.into()), "two steps of one range at the same time");
        open.most = open.most.max(open.open.len());
        Self(calls, range_id)
    }
}
impl Drop for Call<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap().open.remove(self.1);
    }
}
#[async_trait]
impl TelemetrySink<FixtureDomain> for ScriptedWarehouse {
    async fn validate_contract(&self, _: &Contract) -> Result<()> {
        Ok(())
    }
    async fn missing_columns(&self) -> Result<Vec<String>> {
        self.sign_in()?;
        if self.silent.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if !self.changed.lock().unwrap().is_empty() {
            return Ok(vec!["Findings.Count (long)".into()]);
        }
        self.missing.lock().unwrap().clone().ok_or_else(|| DeliveryProblem::Transport.error())
    }
    async fn dispatch(
        &self,
        range: &CommittedRange<FixtureDomain>,
        _: &DeliveryAttempt,
        _: &str,
    ) -> Result<Submission> {
        let (id, now) = (&range.manifest().range_id, self.clock());
        if self.missing.lock().unwrap().as_ref().is_some_and(|missing| !missing.is_empty()) {
            self.refusals.fetch_add(1, Ordering::SeqCst);
            return Err(DeliveryProblem::Transport.error().with_class(FailureClass::Http(HttpFailure::Other)));
        }
        self.sent.lock().unwrap().entry(id.clone()).or_default().push(now);
        self.answer(id).await?;
        Ok(Submission::Accepted)
    }
    async fn receipts(&self, range: &CommittedRange<FixtureDomain>, _: Option<&str>, _: u32) -> Result<ReceiptPage> {
        self.row_reads.fetch_add(1, Ordering::SeqCst);
        self.answer(&range.manifest().range_id).await?;
        let changed = self.changed.lock().unwrap().contains(&range.manifest().range_id);
        let kind = if changed { "real" } else { "long" };
        check_answer([("Count", "long")].into_iter(), [("Count", kind)].into_iter(), 0, 1)?;
        let copies = self.sent(&range.manifest().range_id).into_iter().filter(|sent_at| self.arrived(*sent_at));
        let rows = copies.flat_map(|_| range.manifest().expected_receipts().cloned()).collect();
        Ok(ReceiptPage { rows, next_cursor: None, complete: true })
    }
    async fn publish(&self, range: &VerifiedRange<FixtureDomain>, _: &DeliveryAttempt) -> Result<Publication> {
        let range = range.committed();
        self.answer(&range.manifest().range_id).await?;
        let now = self.clock();
        self.marked.lock().unwrap().entry(range.manifest().range_id.clone()).or_default().push(now);
        Ok(Publication { range_id: range.manifest().range_id.clone(), manifest_digest: range.manifest_digest().into() })
    }
    async fn publication_visible(&self, publication: &Publication, _: &CommittedRange<FixtureDomain>) -> Result<bool> {
        self.answer(&publication.range_id).await?;
        Ok(self.marked(&publication.range_id).is_some_and(|sent_at| self.arrived(sent_at)))
    }
}

/// The pause between two delivery turns when nothing fails.
pub const TURN_MS: i64 = 250;
pub const NEVER: i64 = i64::MAX / 2;

pub struct Machine {
    archive: DeliveryJournal,
    pub analytical: DeliveryJournal,
    pub policy: DeliveryPolicy,
}
impl Machine {
    pub fn new(root: &Path) -> Self {
        let create = |name| DeliveryJournal::create(&root.join(name), contract()).unwrap();
        let policy = DeliveryPolicy { visibility_timeout_ms: Some(360_000), ..Default::default() };
        Self { archive: create("archive"), analytical: create("analytical"), policy }
    }
    pub fn restarted(self, root: &Path) -> Self {
        let policy = self.policy;
        drop(self);
        let open = |name| DeliveryJournal::open(&root.join(name), contract()).unwrap();
        Self { archive: open("archive"), analytical: open("analytical"), policy }
    }
    /// Commits these ranges and puts them in delivery's queue, as an earlier hour would have done.
    /// What the archive's journal rests or has given up.
    pub fn archive_failing(&self) -> crate::failing::Failing {
        self.archive.health_reader().failing()
    }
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
            self.policy,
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
