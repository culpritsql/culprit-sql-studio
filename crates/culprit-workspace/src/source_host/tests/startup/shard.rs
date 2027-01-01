//! A collector with several databases on a clock that the test moves, so that hours take seconds.

use super::collection::LocalProfiles;
use super::every_analysis::EveryAnalysis;
use super::*;
use chrono::{DateTime, Utc};
use culprit_collector::clock;
use culprit_core::evidence::{NativeRange, RangeManifest, settled_diagnostic_parent};
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::fixture::recorded::{read_originals, replica_activity_original};
use culprit_evidence::analytical::write_store::DeliveryAttempt;
use culprit_evidence::delivery::object_store::transport::{
    FileUpload, ObjectRead, ObjectReadTransport, ObjectTransport, ObjectWrite, WriteCondition,
};
use culprit_evidence::delivery::{
    contract::Contract,
    evidence::RowReceipt,
    receipts::ReceiptPage,
    recovery::{CommittedRange, RecoveryOrder, TypedRecoveryRecords},
    sign_in::SignIn,
};
use culprit_model::{
    Error, ErrorCode, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    coverage::{SourceState, StateSourceCoverage},
    native_counters::NativeCounterSample,
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::plan_cache::summary::PlanCacheSummary;
use culprit_native_collector::collector::analytical::test_support::{QualificationFixture, QualificationFixtureCase};
use culprit_native_collector::collector::delivery::file_sink::FileTelemetrySink;
use culprit_native_collector::collector::delivery::recovery::RecoveryStore as _;
use culprit_native_collector::collector::delivery::sink::{Publication, Submission, TelemetrySink, VerifiedRange};
use culprit_native_collector::collector::service::ArchiveOutage;
use culprit_native_collector::collector_service::OpenSink;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionStatus, DiagnosisRefusal, FleetWork, HeldCaptures, QuarantinedCapture};
use culprit_protocol::{
    CollectionTarget, EventHistoryDescription, SampleHistoryDescription, SourcePartition, SourceShutdown,
    StateSnapshotDescription, TelemetryStream, collector_fleet::UNKNOWN_RUN_MS, source_observation::SourceObservation,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, btree_map::Entry},
    net::SocketAddr,
    ops::Range,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64},
    },
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    time::Instant,
};

/// A store in the same region.
const ROUND_TRIP: Duration = Duration::from_millis(30);
/// How long a request waits for a store that doesn't answer.
const GIVEN_UP: Duration = Duration::from_secs(10);
const WAREHOUSE_GIVEN_UP: Duration = Duration::from_secs(20);

/// As many requests at once as the transports of both clouds have.
struct Requests(tokio::sync::Semaphore);
impl Default for Requests {
    fn default() -> Self {
        Self(tokio::sync::Semaphore::new(8))
    }
}

#[derive(Clone, Default)]
pub(super) struct Archive {
    requests: Arc<Requests>,
    commits: Arc<AtomicU64>,
    blobs: Arc<MemoryBlobs>,
    silent: Arc<AtomicBool>,
    /// The object whose first reader finds it silent.
    silent_from: Arc<Mutex<Option<String>>>,
    signed_out: Arc<AtomicBool>,
    without_container: Arc<AtomicBool>,
    without_uploads: Arc<AtomicBool>,
    /// What it answers for an object that it lost, or that is damaged.
    lost: Arc<Mutex<BTreeMap<String, Option<Vec<u8>>>>>,
    upload_ms: Arc<AtomicU64>,
}

impl Archive {
    pub(super) fn answers(&self, answers: bool) {
        self.silent.store(!answers, Ordering::SeqCst);
    }
    pub(super) fn falls_silent_at(&self, object: &str) {
        *self.silent_from.lock().unwrap() = Some(object.into());
    }
    /// Without a credential nobody asks it anything.
    pub(super) fn signs_in(&self, works: bool) {
        self.signed_out.store(!works, Ordering::SeqCst);
    }
    /// It answers that it knows no object, and it takes none.
    pub(super) fn has_container(&self, exists: bool) {
        self.without_container.store(!exists, Ordering::SeqCst);
    }
    pub(super) fn lose(&self, object: &str, damaged: bool) {
        self.lost.lock().unwrap().insert(object.into(), damaged.then(|| b"{}\n".to_vec()));
    }
    pub(super) fn find_everything_again(&self) {
        self.lost.lock().unwrap().clear();
    }
    /// Its small records stay writable, so only the captures have to wait.
    pub(super) fn takes_uploads(&self, takes: bool) {
        self.without_uploads.store(!takes, Ordering::SeqCst);
    }
    pub(super) fn uploads_take(&self, longer: Duration) {
        self.upload_ms.store(longer.as_millis().try_into().unwrap(), Ordering::SeqCst);
    }
    pub(super) fn commits(&self) -> u64 {
        self.commits.load(Ordering::SeqCst)
    }
    async fn answer(&self) -> Result<()> {
        let _request = self.requests.0.acquire().await.unwrap();
        if self.signed_out.load(Ordering::SeqCst) {
            tokio::time::sleep(ROUND_TRIP).await;
            return Err(SignIn::Archive.failed(Error::new(ErrorCode::AuthFailed, "no token")));
        }
        if self.silent.load(Ordering::SeqCst) {
            tokio::time::sleep(GIVEN_UP).await;
            return Err(DeliveryProblem::Transport.error());
        }
        tokio::time::sleep(ROUND_TRIP).await;
        Ok(())
    }
    async fn take(&self) -> Result<()> {
        self.answer().await?;
        if self.without_container.load(Ordering::SeqCst) { Err(DeliveryProblem::Transport.error()) } else { Ok(()) }
    }
}

#[async_trait::async_trait]
impl ObjectReadTransport for Archive {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        if self.silent_from.lock().unwrap().take_if(|object| object == key).is_some() {
            self.answers(false);
        }
        self.answer().await?;
        if self.without_container.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let Some(lost) = self.lost.lock().unwrap().get(key).cloned() else { return self.blobs.get(key).await };
        let bytes = lost.map(|bytes| (bytes.len() as u64, std::io::Cursor::new(bytes)));
        Ok(bytes.map(|(bytes, body)| ObjectRead { etag: "\"damaged\"".into(), bytes, body: Box::pin(body) }))
    }
}

#[async_trait::async_trait]
impl ObjectTransport for Archive {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        self.take().await?;
        self.commits.fetch_add(u64::from(key.starts_with("ranges/")), Ordering::SeqCst);
        self.blobs.put(key, bytes, condition).await
    }
    async fn put_file(&self, key: &str, upload: FileUpload) -> Result<ObjectWrite> {
        self.take().await?;
        if self.without_uploads.load(Ordering::SeqCst) {
            return Err(DeliveryProblem::Transport.error());
        }
        tokio::time::sleep(Duration::from_millis(self.upload_ms.load(Ordering::SeqCst))).await;
        self.blobs.put_file(key, upload).await
    }
}

/// What the warehouse takes and doesn't show.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Held {
    /// The last row of a range. The others are there.
    Rows,
    Markers,
}

/// One transfer to the warehouse.
#[derive(Clone, Debug)]
pub(super) struct Sent {
    pub(super) at: DateTime<Utc>,
    pub(super) visible: DateTime<Utc>,
    pub(super) range_id: String,
    /// None for the marker that makes the range readable.
    pub(super) batch: Option<(TelemetryStream, String)>,
}

/// As in ADX, the first transfer to a table opens a window, and all that joins it is visible some seconds after its end.
#[derive(Default)]
struct Windows {
    length: Duration,
    ingestion: Duration,
    /// When the last window of each table ends. None is the table of the markers.
    ends: HashMap<Option<TelemetryStream>, DateTime<Utc>>,
}

/// In the order they were sent, and by range: every question is about one of them, and a day has ten thousand.
#[derive(Default)]
struct Transfers {
    all: Vec<Sent>,
    of_range: HashMap<String, Vec<usize>>,
}

impl Transfers {
    fn add(&mut self, sent: Sent) {
        self.of_range.entry(sent.range_id.clone()).or_default().push(self.all.len());
        self.all.push(sent);
    }
    fn visible(&self, range: &RangeManifest) -> impl Iterator<Item = &Sent> {
        let now = clock::now();
        let of_range = self.of_range.get(&range.range_id).into_iter().flatten();
        of_range.map(|index| &self.all[*index]).filter(move |sent| sent.visible <= now)
    }
}

/// A warehouse that keeps what it gets, except while it is away.
#[derive(Clone)]
pub(super) struct Warehouse {
    root: PathBuf,
    away: Arc<AtomicBool>,
    held: Arc<Mutex<Option<(Held, String)>>>,
    windows: Arc<Mutex<Windows>>,
    sent: Arc<Mutex<Transfers>>,
}

impl Warehouse {
    pub(super) fn at(root: &Path) -> Self {
        Self {
            root: root.join("warehouse"),
            away: Arc::default(),
            held: Arc::default(),
            windows: Arc::default(),
            sent: Arc::default(),
        }
    }
    pub(super) fn with_windows(self, length: Duration, ingestion: Duration) -> Self {
        *self.windows.lock().unwrap() = Windows { length, ingestion, ends: HashMap::new() };
        self
    }
    /// From now on for one database, until `release`.
    pub(super) fn hold(&self, held: Held, database: &str) {
        *self.held.lock().unwrap() = Some((held, database.into()));
    }
    pub(super) fn release(&self) {
        *self.held.lock().unwrap() = None;
    }
    pub(super) fn sent(&self) -> Vec<Sent> {
        self.sent.lock().unwrap().all.clone()
    }
    /// One marker for each range and one transfer for each of its batches.
    pub(super) fn assert_everything_arrived_once(&self, archived: &[RangeManifest]) {
        let sent = self.sent();
        let times = |range: &str, batch: Option<&str>| {
            let same = |sent: &&Sent| sent.range_id == range && sent.batch.as_ref().map(|(_, id)| id.as_str()) == batch;
            sent.iter().filter(same).count()
        };
        for range in archived {
            assert_eq!(times(&range.range_id, None), 1, "one marker for {}", range.range_id);
            for batch in range.batches.iter().filter(|batch| batch.delivery_required && !batch.rows.is_empty()) {
                assert_eq!(times(&range.range_id, Some(&batch.batch_id)), 1, "one transfer of {}", batch.batch_id);
            }
        }
        assert_eq!(sent.iter().filter(|sent| sent.batch.is_none()).count(), archived.len());
    }
    fn holds(&self, held: Held, range: &CommittedRange<NativeRange>) -> bool {
        let CollectionTarget::Database(target) = &range.manifest().source.target else { return false };
        self.held.lock().unwrap().as_ref().is_some_and(|known| *known == (held, target.database.clone()))
    }
    fn take(&self, range: &CommittedRange<NativeRange>, batch_id: Option<&str>) {
        let range = range.manifest();
        let batch = range.batches.iter().find(|batch| Some(batch.batch_id.as_str()) == batch_id);
        if batch.is_some_and(|batch| batch.rows.is_empty()) {
            return; // Nothing travels.
        }
        let batch = batch.map(|batch| (batch.stream, batch.batch_id.clone()));
        let (at, windows) = (clock::now(), &mut *self.windows.lock().unwrap());
        let end = windows.ends.entry(batch.as_ref().map(|(stream, _)| *stream)).or_insert(at);
        if *end <= at {
            *end = at + windows.length;
        }
        let visible = *end + windows.ingestion;
        self.sent.lock().unwrap().add(Sent { at, visible, range_id: range.range_id.clone(), batch });
    }
    /// The rows of this range that aren't there yet.
    fn hidden(&self, range: &RangeManifest) -> Vec<RowReceipt> {
        let sent = self.sent.lock().unwrap();
        let on_its_way =
            |batch: &str| !sent.visible(range).any(|sent| sent.batch.as_ref().is_some_and(|(_, id)| id == batch));
        let batches = range.batches.iter().filter(|batch| on_its_way(&batch.batch_id));
        batches.flat_map(|batch| batch.rows.iter().cloned()).collect()
    }
    fn shows_marker(&self, range: &RangeManifest) -> bool {
        self.sent.lock().unwrap().visible(range).any(|sent| sent.batch.is_none())
    }
    pub(super) fn answers(&self, answers: bool) {
        self.away.store(!answers, Ordering::SeqCst);
    }
    pub(super) fn sink(&self) -> OpenSink {
        let warehouse = self.clone();
        Arc::new(move |contract, recovery| {
            let known = warehouse.root.exists();
            let open = if known { FileTelemetrySink::open } else { FileTelemetrySink::create };
            let kept = open(&warehouse.root, contract, recovery)?;
            Ok(Box::new(OpenWarehouse { kept, warehouse: warehouse.clone() }))
        })
    }
}

struct OpenWarehouse {
    kept: FileTelemetrySink<NativeRange>,
    warehouse: Warehouse,
}

impl OpenWarehouse {
    async fn answer(&self) -> Result<()> {
        if self.warehouse.away.load(Ordering::SeqCst) {
            tokio::time::sleep(WAREHOUSE_GIVEN_UP).await;
            return Err(DeliveryProblem::Transport.error());
        }
        tokio::time::sleep(ROUND_TRIP).await;
        Ok(())
    }
}

#[async_trait::async_trait]
impl TelemetrySink<NativeRange> for OpenWarehouse {
    async fn validate_contract(&self, contract: &Contract) -> Result<()> {
        self.kept.validate_contract(contract).await
    }
    async fn dispatch(
        &self,
        range: &CommittedRange<NativeRange>,
        attempt: &DeliveryAttempt,
        batch_id: &str,
    ) -> Result<Submission> {
        self.answer().await?;
        self.warehouse.take(range, Some(batch_id));
        self.kept.dispatch(range, attempt, batch_id).await
    }
    async fn receipts(
        &self,
        range: &CommittedRange<NativeRange>,
        cursor: Option<&str>,
        page_rows: u32,
    ) -> Result<ReceiptPage> {
        self.answer().await?;
        let mut page = self.kept.receipts(range, cursor, page_rows).await?;
        let mut hidden = self.warehouse.hidden(range.manifest());
        if self.warehouse.holds(Held::Rows, range) {
            hidden.extend(range.manifest().expected_receipts().last().cloned());
        }
        page.rows.retain(|row| !hidden.contains(row));
        Ok(page)
    }
    async fn publish(&self, range: &VerifiedRange<NativeRange>, attempt: &DeliveryAttempt) -> Result<Publication> {
        self.answer().await?;
        self.warehouse.take(range.committed(), None);
        self.kept.publish(range, attempt).await
    }
    async fn publication_visible(
        &self,
        publication: &Publication,
        range: &CommittedRange<NativeRange>,
    ) -> Result<bool> {
        self.answer().await?;
        let shown = self.warehouse.shows_marker(range.manifest()) && !self.warehouse.holds(Held::Markers, range);
        Ok(self.kept.publication_visible(publication, range).await? && shown)
    }
}

/// Takes its time, as a real server does.
struct Read {
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    queries: u32,
}

#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for Read {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        tokio::time::sleep(Duration::from_millis(400)).await;
        self.queries += 1;
        Ok(self.source.clone())
    }
    fn query_count(&self) -> u32 {
        self.queries
    }
    async fn read_page(&mut self, stream: TelemetryStream, _: Option<&str>) -> Result<CollectionRead> {
        self.queries += 1;
        let records = self.rows.extract_if(.., |row| row.stream() == stream).collect();
        Ok(CollectionRead::Page { records, next_cursor: None })
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        Ok(SourceCompletion::Verified)
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}

type Recorded = (CollectionDescription, Vec<TelemetryRecord>);

/// What a read that found nothing names as its source. An analysis refuses a cleanup read with one that SQL Server doesn't
/// declare for it.
/// The source and the rows of a read that nobody has recorded. It finds nothing, but SQL Server always counts its plans.
fn unrecorded(dataset: SnapshotDataset) -> (&'static str, Vec<TelemetryRecord>) {
    match dataset {
        SnapshotDataset::Cleanup => (culprit_mssql::sources::OPEN_TRANSACTIONS.name, vec![]),
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PlanCacheSummary)) => {
            let source = culprit_mssql::read_sources::query_store::PLAN_CACHE_USE.id;
            let healthy = PlanCacheSummary {
                total_plans: 400,
                total_bytes: 64 << 20,
                adhoc_lookup_one_entries: 20,
                adhoc_lookup_one_bytes: 1 << 20,
                prepared_lookup_one_entries: 10,
                prepared_lookup_one_bytes: 1 << 20,
            };
            let row = |sample: NativeCounterSample| {
                let key = sample.key.clone();
                TelemetryRecord::Operational(culprit_core::Observation::sample(
                    source,
                    &key,
                    culprit_core::ObservationBody::CounterSample(sample),
                ))
            };
            (source, healthy.counters().map(row).into())
        }
        _ => ("fixture", vec![]),
    }
}

/// SQL Server says whose transactions a cleanup read is about. The recorded activity is from a copy of another database.
fn one_instance() -> SourcePartition {
    let member = SharedResourceIdentity {
        engine: engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-machine"),
        native: NativeIdentity::new("fixture-instance"),
    };
    SourcePartition::InstanceLocal { member: Some(member), epoch: Some("fixture-start".into()) }
}

/// What the databases answer.
pub(super) struct Reads {
    activity: Recorded,
    /// One recorded read of every SQL Server dataset that needs no other read first.
    snapshots: Vec<(SnapshotDataset, Recorded)>,
}

impl Reads {
    pub(super) fn recorded() -> Self {
        let mut snapshots: Vec<(SnapshotDataset, Recorded)> = vec![];
        for original in read_originals().values() {
            let one = serde_json::from_str::<Recorded>(original.get()).map(|recorded| vec![recorded]);
            let recorded = one.or_else(|_| serde_json::from_str::<Vec<Recorded>>(original.get())).unwrap_or_default();
            for recorded in recorded {
                let Some(dataset) = recorded.0.observation.snapshot().map(|snapshot| snapshot.dataset) else {
                    continue;
                };
                let plain = CollectionRequest {
                    selection: CollectionSelection::plain_snapshot(dataset),
                    subject: CollectionSubject::Database,
                    budget: CollectionBudget::default(),
                };
                let fits = plain.validate().is_ok() && recorded.0.matches_request(&plain).is_ok();
                let database = matches!(&recorded.0.target, CollectionTarget::Database(_));
                let native = recorded.0.target.engine() == engine_ids::MSSQL;
                if fits && database && native && snapshots.iter().all(|(known, _)| *known != dataset) {
                    snapshots.push((dataset, recorded));
                }
            }
        }
        let fixture = QualificationFixture::baseline_activity(QualificationFixtureCase::Approve);
        Self { activity: (fixture.source, replica_activity_original().1), snapshots }
    }

    /// The same databases while nobody uses them.
    pub(super) fn idle(mut self) -> Self {
        let (source, rows) = &mut self.activity;
        rows.clear();
        let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!("no activity") };
        (snapshot.native_rows, snapshot.observations) = (0, 0);
        snapshot.coverage = StateSourceCoverage::collected(snapshot.coverage.source.clone(), 0);
        self
    }

    /// The same databases while each request has run so long that it opens an incident, and waits for nothing.
    pub(super) fn with_long_requests(mut self) -> Self {
        for row in &mut self.activity.1 {
            let TelemetryRecord::Activity(row) = row else { panic!("not activity") };
            if row.key.request.is_some() {
                (row.elapsed_ms, row.wait) = (Some(culprit_model::Counter::new(UNKNOWN_RUN_MS.into())), None);
            }
        }
        self
    }

    pub(super) fn datasets(&self) -> impl Iterator<Item = SnapshotDataset> {
        self.snapshots.iter().map(|(dataset, _)| *dataset)
    }

    pub(super) fn answer(&self, database: &str, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        self.answer_at(clock::now(), database, request)
    }

    /// The server has its own clock.
    pub(super) fn answer_at(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        database: &str,
        request: &CollectionRequest,
    ) -> Result<Box<TelemetrySource>> {
        let at = |ago: i64| (now - chrono::TimeDelta::milliseconds(ago)).to_rfc3339();
        let (mut source, mut rows) = self.activity.clone();
        let CollectionTarget::Database(target) = &mut source.target else { panic!("not a database") };
        (target.database, target.incarnation) = (database.into(), Some(format!("created-as-{database}")));
        if request.selection.collection() != TelemetryCollection::Activity {
            rows.clear();
        }
        match &request.selection {
            CollectionSelection::Activity { focus: None, .. } => {
                let SourceObservation::Activity { snapshot, .. } = &mut source.observation else {
                    panic!("no activity")
                };
                (snapshot.observed_from, snapshot.at, snapshot.observed_until) = (at(2), at(1), at(0));
                for row in &mut rows {
                    let TelemetryRecord::Activity(row) = row else { panic!("not activity") };
                    row.database = Some(database.into());
                }
            }
            CollectionSelection::DeadlockHistory { from, until, .. } => {
                source.observation = SourceObservation::event_history(EventHistoryDescription {
                    from: from.clone(),
                    until: until.clone(),
                    observed_at: at(0),
                    retained_from: None,
                    history_complete: false,
                    read_until: None,
                    next: None,
                    unavailable_error: None,
                });
            }
            CollectionSelection::ResourceHistory { from, until } => {
                source.observation = SourceObservation::retained_samples(SampleHistoryDescription {
                    from: from.clone(),
                    until: until.clone(),
                    observed_at: at(0),
                    available_from: Some(from.clone()),
                    available_until: Some(until.clone()),
                    expected_samples: 0,
                    nominal_period_ms: Some(15_000),
                });
            }
            CollectionSelection::Snapshot { dataset, input: None } => {
                match self.snapshots.iter().find(|(known, _)| known == dataset) {
                    Some((_, recorded)) => (source, rows) = recorded.clone(),
                    None => {
                        let (found_in, found) = unrecorded(*dataset);
                        rows = found;
                        let snapshot = StateSnapshotDescription {
                            dataset: *dataset,
                            observed_from: at(1),
                            observed_until: at(0),
                            records: rows.len() as u32,
                            sources: vec![StateSourceCoverage::collected(found_in.into(), rows.len() as u32)],
                        };
                        source.observation = if *dataset == SnapshotDataset::Cleanup {
                            source.partition = one_instance();
                            SourceObservation::local_resource(snapshot, true)
                        } else {
                            SourceObservation::plain_snapshot(snapshot)
                        };
                    }
                }
            }
            _ => return Err(Error::new(ErrorCode::PermissionDenied, "refused by the fixture")),
        }
        Ok(Box::new(Read { source, rows, queries: 0 }))
    }
}

pub(super) fn schedule(id: impl Into<String>, every_seconds: u32, collection: ScheduledCollection) -> FleetSchedule {
    let budget = CollectionBudget {
        statement_timeout_ms: 1_000,
        total_timeout_ms: 15_000,
        max_queries: 12,
        ..CollectionBudget::default()
    };
    FleetSchedule { id: id.into(), every_seconds, jitter_seconds: 0, collection, budget }
}

/// What the name of a connection ends with if it asks for a readable copy of the database that it names before.
pub(super) const COPY: &str = "-copy";

/// Every database has the same schedules. The second name is the pool it shares with others.
pub(super) fn config(root: &Path, databases: &[(&str, &str)], schedules: &[FleetSchedule]) -> CollectorConfig {
    let mut config = external_config(root);
    config.health_listen.set_port(0);
    let connections = Workspace::open_in(&config.workspace, Arc::new(culprit_portable_roster::builtin_roster()));
    let fixture = config.inventory.targets.pop().unwrap();
    config.source_credentials.clear();
    for (name, group) in databases {
        let mut connection = connections.store.get("fixture").unwrap();
        let copy_of = name.strip_suffix(COPY);
        connection.options.extend(copy_of.map(|_| ("applicationIntent".to_owned(), "ReadOnly".to_owned())));
        (connection.id, connection.database) = (String::new(), Some(copy_of.unwrap_or(name).into()));
        connections.store.put(name, connection).unwrap();
        config.source_credentials.insert((*name).into(), "source".into());
        let mut target = fixture.clone();
        (target.id, target.connection, target.admission_group) = ((*name).into(), (*name).into(), (*group).into());
        target.schedules = schedules.to_vec();
        config.inventory.targets.push(target);
    }
    config.validate().unwrap();
    config
}

/// The warehouse is slow and then fails, for the whole test.
pub(super) fn runtime(
    archive: &Archive,
    answer: impl Fn(&str, &CollectionRequest) -> Result<Box<TelemetrySource>> + Send + Sync + 'static,
) -> CollectorRuntime {
    culprit_admission::durable_fs::skip_the_disk();
    let registration = super::super::monitoring::scripted_registration(answer);
    CollectorRuntime::empty(Arc::new(culprit_portable_roster::builtin_roster()))
        .with_recovery_provider(Arc::new(ExternalRecovery::new(archive.clone())))
        .unwrap()
        .with_provider(engine_ids::MSSQL, registration)
        .unwrap()
        .with_credentials(Arc::new(LocalProfiles::slow_warehouse(WAREHOUSE_GIVEN_UP)))
        .unwrap()
}

/// What a test has listened to.
pub(super) trait Accepted: ServiceReporter {
    /// How many complete samples of a database there have been.
    fn accepted(&self, database: &str) -> usize;
    /// Which reads weren't complete, and why.
    fn incomplete(&self) -> Vec<String> {
        vec![]
    }
}

/// What the queue still has, and who still needs it.
async fn still_queued(config: &CollectorConfig) -> String {
    let queue = match Outbox::inspect(&config.state.join("outbox"), 1, None).await {
        Ok(queue) => queue,
        Err(error) => return format!("nobody can read the queue: {error:?}"),
    };
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
    let journal = rusqlite::Connection::open_with_flags(config.state.join("outbox/journal.sqlite3"), flags).unwrap();
    let every_capture = "SELECT c.state||' '||c.collection||' '||iif(c.archive_range IS NULL,'not ','')||'archived '||
        ifnull(c.problem,''),group_concat(p.owner) FROM captures c LEFT JOIN diagnostic_pins p USING(observation_id)
        GROUP BY c.observation_id";
    let mut captures = journal.prepare(every_capture).unwrap();
    let captures = captures.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)));
    let mut kinds = BTreeMap::<_, u32>::new();
    for (capture, owners) in captures.unwrap().map(std::result::Result::unwrap) {
        // Behind the last colon is only one owner of that kind.
        let kind = |owner: &str| owner.rsplit_once(':').map_or(owner, |(kind, _)| kind).to_owned();
        let owners = owners.iter().flat_map(|owners| owners.split(',')).map(kind).collect::<BTreeSet<_>>();
        *kinds.entry((capture, owners)).or_default() += 1;
    }
    let waiting = super::full_queue::undiagnosed(&config.state);
    let (captures, unarchived, failed) = (queue.captures, queue.unarchived, queue.failed_work);
    format!(
        "the queue has {captures} captures, {unarchived} not in the archive, {waiting} without a diagnosis\n\
         what each kind waits for: {kinds:#?}\nfailed work: {failed:?}"
    )
}

/// The clock jumps to the next timer, so a wait for something that never comes would go on for ever.
pub(super) async fn until(
    config: &CollectorConfig,
    what: &str,
    (within, look): (Duration, Duration),
    reached: impl AsyncFn() -> bool,
) {
    let began = Instant::now();
    while !reached().await {
        assert!(began.elapsed() < within, "after {within:?} still not: {what}; {}", still_queued(config).await);
        tokio::time::sleep(look).await;
    }
}

/// Longer than any script but those of `a_day`.
const LONGEST_SCRIPT: Duration = Duration::from_secs(8 * 3_600);

/// The collector runs while the test does this. A run that takes no sample of a database shows nothing about it.
pub(super) async fn during<T>(
    runtime: &CollectorRuntime,
    config: &CollectorConfig,
    log: &impl Accepted,
    script: impl Future<Output = T>,
) -> T {
    during_at_most(LONGEST_SCRIPT, runtime, config, log, script).await
}

/// The same for a script that may last this long.
pub(super) async fn during_at_most<T>(
    longest: Duration,
    runtime: &CollectorRuntime,
    config: &CollectorConfig,
    log: &impl Accepted,
    script: impl Future<Output = T>,
) -> T {
    let accepted =
        || config.inventory.targets.iter().map(|target| log.accepted(&target.connection)).collect::<Vec<_>>();
    let (cancellation, before) = (CancellationToken::new(), accepted());
    let analyses = EveryAnalysis { log, shutdown: &cancellation };
    let run = runtime.run(config, SourceMode::Collect, &cancellation, None, &analyses);
    tokio::pin!(run);
    let result = tokio::select! {
        biased;
        result = &mut run => panic!("the collector stopped: {result:?}"),
        result = tokio::time::timeout(longest, script) => result,
    };
    let Ok(result) = result else {
        let (queued, incomplete) = (still_queued(config).await, log.incomplete().join("\n"));
        panic!(
            "the script has no end after {longest:?}: {before:?} samples, then {:?}; {queued}\n{incomplete}",
            accepted()
        );
    };
    cancellation.cancel();
    run.await.unwrap();
    let after = accepted();
    let every = before.iter().zip(&after).all(|(before, after)| after > before);
    let why = || log.incomplete().join("\n");
    assert!(every, "a database had no complete sample in this run: {before:?}, then {after:?}\n{}", why());
    result
}

/// For the health output, which a test can ask only when it knows the port. Whoever asks the system for any port gets one
/// above these. So nobody takes this one before the service listens there, and another test program begins somewhere else.
pub(super) fn free_address() -> SocketAddr {
    static GIVEN: AtomicUsize = AtomicUsize::new(0);
    let first = std::process::id() as usize % 100 * 100;
    loop {
        let port = 20_000 + (first + GIVEN.fetch_add(1, Ordering::SeqCst)) % 10_000;
        let address = SocketAddr::from(([127, 0, 0, 1], port.try_into().unwrap()));
        if std::net::TcpListener::bind(address).is_ok() {
            return address;
        }
    }
}

#[test]
fn nobody_else_gets_the_port_that_a_test_keeps_for_the_service() {
    let given: BTreeSet<_> = (0..50).map(|_| free_address().port()).collect();
    assert_eq!(given.len(), 50);
    assert!(given.iter().all(|port| (20_000..30_000).contains(port)), "{given:?}");
}

pub(super) async fn get(address: SocketAddr, path: &str) -> Option<String> {
    let mut socket = TcpStream::connect(address).await.ok()?;
    socket.write_all(format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes()).await.ok()?;
    let mut reply = String::new();
    socket.read_to_string(&mut reply).await.ok()?;
    Some(reply)
}

/// None while the service starts.
pub(super) async fn metrics(address: SocketAddr) -> Option<String> {
    get(address, "/metrics").await.filter(|reply| reply.contains("culprit_collector_uptime_seconds"))
}

/// Query Store closes its hours with those of the clock, and only such an hour counts as a whole one. This waits for the
/// moment that is so many minutes before the end of one, and returns that end.
pub(super) async fn minutes_before_an_hour_ends(minutes: i64) -> DateTime<Utc> {
    let soonest = clock::now().timestamp() + minutes * 60;
    let end = DateTime::from_timestamp((soonest.div_euclid(3_600) + 1) * 3_600, 0).unwrap();
    tokio::time::sleep((end - chrono::TimeDelta::minutes(minutes) - clock::now()).to_std().unwrap()).await;
    end
}

/// Without new samples nothing is on its way any more after a while.
pub(super) async fn everything_is_delivered(
    runtime: &CollectorRuntime,
    config: &CollectorConfig,
    log: &impl ServiceReporter,
) {
    let stop = CancellationToken::new();
    let log = EveryAnalysis { log, shutdown: &stop };
    let deliver = runtime.run(config, SourceMode::DeliveryOnly, &stop, None, &log);
    let wait = async {
        tokio::time::sleep(Duration::from_secs(900)).await;
        stop.cancel();
    };
    tokio::join!(deliver, wait).0.unwrap();
    let adapters = ConfiguredAdapters::new(config, SourceMode::DeliveryOnly, runtime).unwrap();
    let recovery = adapters.open(RecoveryStart::Open).await.unwrap().recovery;
    let undelivered = recovery.pending_ranges(None, 128, RecoveryOrder::OldestFirst).await.unwrap().range_ids;
    assert_eq!(undelivered.len(), 0, "the archive still lists them");
}

/// A whole collector with an archive that can go away. The test chooses what it listens to.
pub(super) struct Shard<Log> {
    pub(super) archive: Archive,
    pub(super) config: CollectorConfig,
    pub(super) log: Log,
    pub(super) local: OpenAdapters<Workspace>,
    runtime: CollectorRuntime,
    _root: tempfile::TempDir,
}

impl<Log: Accepted + Default> Shard<Log> {
    pub(super) async fn new(
        databases: &[(&str, &str)],
        schedules: &[FleetSchedule],
        limits: OutboxLimits,
        answer: impl Fn(&str, &CollectionRequest) -> Result<Box<TelemetrySource>> + Send + Sync + 'static,
    ) -> Self {
        let (root, archive) = (tempfile::tempdir().unwrap(), Archive::default());
        let mut config = config(root.path(), databases, schedules);
        config.limits = limits;
        let runtime = runtime(&archive, answer);
        let local = ConfiguredAdapters::new(&config, SourceMode::DeliveryOnly, &runtime)
            .unwrap()
            .open(RecoveryStart::Initialize)
            .await
            .unwrap();
        Self { archive, config, log: Log::default(), local, runtime, _root: root }
    }

    pub(super) async fn during<T>(&self, script: impl Future<Output = T>) -> T {
        during(&self.runtime, &self.config, &self.log, script).await
    }

    pub(super) async fn archived(&self) -> Vec<RangeManifest> {
        self.local.recovery.committed_ranges().await.unwrap()
    }
}

/// Another writer took the last slot, so this read hasn't started and stays due.
pub(super) fn found_no_slot(event: &FleetCollectionEvent) -> bool {
    let rule = event.diagnostic.as_ref().and_then(|diagnostic| diagnostic.locator_in_test());
    rule == Some("outbox.room.captures")
}

/// When this read ended, how that went, and where its time went.
#[cfg(feature = "mssql-native-tests")]
fn timeline_of(event: &FleetCollectionEvent) -> String {
    let parts = event.times.parts().map(|(part, ms)| format!("{part} {ms}")).collect::<Vec<_>>().join(", ");
    let rest =
        event.times.rested.map(|rest| format!(", rest for {:?}, {} ms postponed", rest.reason, rest.postponed_ms));
    let refused = event.diagnostic.as_ref().and_then(|diagnostic| diagnostic.pressure.as_ref());
    format!(
        "{} {} {:?} {:?}: ms {parts}{}{}",
        Utc::now().format("%H:%M:%S%.3f"),
        event.schedule,
        event.work,
        event.status,
        rest.unwrap_or_default(),
        refused.map(|load| format!(", {load:?}")).unwrap_or_default()
    )
}

/// Every sample has to be complete.
#[derive(Default)]
pub(super) struct Samples {
    pub(super) taken: Mutex<BTreeMap<String, Vec<(Instant, String)>>>,
    /// The recipes of the reads of each database that have ended, also when the server refused one.
    ended: Mutex<BTreeMap<String, Vec<String>>>,
    /// When each of them ended and where its time went. For a test on a real server.
    #[cfg(feature = "mssql-native-tests")]
    told: Mutex<Vec<(Instant, String, String)>>,
    pub(super) refused: Mutex<Vec<(String, DiagnosisRefusal, u64)>>,
    pub(super) quarantined: Mutex<Vec<QuarantinedCapture>>,
    /// Every message about the archive.
    pub(super) outages: Mutex<Vec<Option<ArchiveOutage>>>,
    /// The limit that new work waits for.
    pub(super) full: Mutex<Vec<OutboxProblem>>,
    /// The refused follow-ups, for a test whose login lacks a right. Without a list, every sample has to be complete.
    pub(super) missing_rights: Mutex<Option<Vec<RefusedQuestion>>>,
    /// The first time that each read didn't get everything, for a test that says all of them at its end. Without this
    /// list, the first one ends the test.
    incomplete: Mutex<Option<BTreeMap<String, String>>>,
}

/// A question that a server refused because the login lacks a right.
#[derive(Clone, Debug)]
pub(super) struct RefusedQuestion {
    pub(super) recipe: String,
    /// What a person reads about the refusal, with the name of the right.
    pub(super) says: String,
    /// And about what is known without the answer.
    pub(super) known: Option<String>,
}

impl ServiceReporter for Samples {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        if found_no_slot(event) {
            return Ok(());
        }
        self.ended.lock().unwrap().entry(event.connection.clone()).or_default().push(event.schedule.clone());
        #[cfg(feature = "mssql-native-tests")]
        self.told.lock().unwrap().push((Instant::now(), event.schedule.clone(), timeline_of(event)));
        if let (Some(rights), Some(refused)) = (&mut *self.missing_rights.lock().unwrap(), &event.refused_followup) {
            let refusal = event.diagnostic.as_ref().unwrap().refusal.as_ref().unwrap();
            let (recipe, says) = (event.schedule.clone(), refusal.message().render());
            rights.push(RefusedQuestion { recipe, says, known: refused.missing_right.clone() });
            return Ok(());
        }
        if !self.is_complete(event) {
            return Ok(());
        }
        // The first steps of a history only plan it, and nobody saves anything from a source that this server doesn't have
        // or that nobody has set up there.
        let Some(capture) = event.capture.as_ref().filter(|_| event.work == FleetWork::Capture) else {
            let is_not_there =
                event.native_coverage == Some(SourceState::NotApplicable) || event.not_set_up().is_some();
            assert!(event.work != FleetWork::Capture || is_not_there, "{event:?}");
            return Ok(());
        };
        let sample = (Instant::now(), capture.observation_id.clone());
        self.taken.lock().unwrap().entry(event.connection.clone()).or_default().push(sample);
        Ok(())
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        let Some(incomplete) = &mut *self.incomplete.lock().unwrap() else {
            panic!("collection has to wait: {notice:?}")
        };
        incomplete.entry("collection has to wait".into()).or_insert_with(|| format!("{notice:?}"));
        Ok(())
    }
    fn diagnosis_refused(&self, connection: &str, refusal: &DiagnosisRefusal, samples: u64) -> Result<()> {
        self.refused.lock().unwrap().push((connection.into(), refusal.clone(), samples));
        Ok(())
    }
    fn capture_quarantined(&self, capture: &QuarantinedCapture) -> Result<()> {
        self.quarantined.lock().unwrap().push(capture.clone());
        Ok(())
    }
    fn outbox_full(&self, error: &Error, _: HeldCaptures) -> Result<()> {
        let Some(culprit_model::ErrorDetail::Outbox(problem)) = error.detail else { panic!("not full: {error:?}") };
        self.full.lock().unwrap().push(problem);
        Ok(())
    }
    fn archive(&self, outage: Option<ArchiveOutage>) -> Result<()> {
        self.outages.lock().unwrap().push(outage);
        Ok(())
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        Ok(())
    }
}

impl Accepted for Samples {
    fn accepted(&self, database: &str) -> usize {
        self.taken.lock().unwrap().get(database).map_or(0, Vec::len)
    }
    fn incomplete(&self) -> Vec<String> {
        let incomplete = self.incomplete.lock().unwrap();
        incomplete.iter().flatten().map(|(read, why)| format!("{read}, {why}")).collect()
    }
}

impl Samples {
    pub(super) fn with_all_incomplete() -> Self {
        Self { incomplete: Mutex::new(Some(BTreeMap::new())), ..Self::default() }
    }

    pub(super) fn is_complete(&self, event: &FleetCollectionEvent) -> bool {
        let is_complete = event.status == CollectionStatus::Complete;
        let refusal = event.diagnostic.as_ref().and_then(|diagnostic| diagnostic.refusal.as_ref());
        match (&mut *self.incomplete.lock().unwrap(), &mut *self.missing_rights.lock().unwrap(), refusal) {
            // A report that the login can't have at all. The test says which right that may be.
            (Some(_), Some(rights), Some(refusal)) if !is_complete => {
                let (recipe, says) = (event.schedule.clone(), refusal.message().render());
                rights.push(RefusedQuestion { recipe, says, known: None });
            }
            (Some(incomplete), ..) if !is_complete => {
                let read = format!("{} of {}: {:?}", event.schedule, event.connection, event.status);
                incomplete.entry(read).or_insert_with(|| format!("{:?}", event.diagnostic));
            }
            _ => assert!(is_complete, "{event:?}"),
        }
        is_complete
    }

    /// Everything that was incomplete since the list began.
    pub(super) fn all_incomplete(&self) -> Vec<String> {
        assert!(self.incomplete.lock().unwrap().is_some(), "the test began a list");
        self.incomplete()
    }

    /// How many reads of this database with one of these recipes have ended.
    pub(super) fn ended(&self, database: &str, is_one: impl Fn(&str) -> bool) -> usize {
        self.ended.lock().unwrap().get(database).map_or(0, |ended| ended.iter().filter(|recipe| is_one(recipe)).count())
    }

    /// A line about each read in the order in which they ended.
    #[cfg(feature = "mssql-native-tests")]
    pub(super) fn timeline(&self) -> String {
        self.told.lock().unwrap().iter().map(|(_, _, line)| line.as_str()).collect::<Vec<_>>().join("\n")
    }

    /// How long ago the last read of this kind ended. `None` if there was none.
    #[cfg(feature = "mssql-native-tests")]
    pub(super) fn since_the_last(&self, recipe: &str) -> Option<Duration> {
        let told = self.told.lock().unwrap();
        told.iter().rev().find(|(_, ended, _)| ended == recipe).map(|(at, ..)| at.elapsed())
    }

    /// How long after the last poll before it the first read of this kind ended. `None` if there was none.
    #[cfg(feature = "mssql-native-tests")]
    pub(super) fn answered_after(&self, poll: &str, recipe: &str) -> Option<Duration> {
        let told = self.told.lock().unwrap();
        let first = told.iter().position(|(_, ended, _)| ended == recipe)?;
        let polled = told[..first].iter().rev().find(|(_, ended, _)| ended == poll)?;
        Some(told[first].0 - polled.0)
    }

    /// A poll is due every minute and may start this much later.
    pub(super) const LONGEST_GAP: Duration = Duration::from_secs(75);

    pub(super) fn assert_on_time(&self, database: &str, during: Range<Instant>) {
        let taken = self.taken.lock().unwrap();
        let times = taken[database].iter().map(|(at, _)| *at).filter(|at| during.contains(at));
        let times = [during.start].into_iter().chain(times).chain([during.end]).collect::<Vec<_>>();
        let longest = times.windows(2).map(|pair| pair[1] - pair[0]).max().unwrap();
        let after = times.iter().map(|at| (*at - during.start).as_secs()).collect::<Vec<_>>();
        assert!(longest <= Self::LONGEST_GAP, "{database} had no sample for {longest:?}, only after {after:?} seconds");
    }
}

/// Every incident that this diagnosis changed, as it leaves it.
pub(super) async fn revisions(
    local: &OpenAdapters<Workspace>,
    diagnosis: &RangeManifest,
) -> Vec<Box<DiagnosticRevision>> {
    let mut revisions = vec![];
    for batch in &diagnosis.batches {
        let mut records = TypedRecoveryRecords::<ExportedRecord>::open(&*local.recovery, batch).await.unwrap();
        while let Some(row) = records.next().await.unwrap() {
            if let TelemetryRecord::Operational(culprit_core::Observation {
                body: culprit_core::ObservationBody::DiagnosticRevision(revision),
                ..
            }) = row.record
            {
                revisions.push(revision);
            }
        }
    }
    revisions
}

/// The diagnosis of each sample in the archive. Nobody analyzes a sample twice. But an incident can say later why one of
/// its questions isn't asked, and that is saved as another diagnosis of the last sample.
pub(super) async fn diagnoses_by_sample(local: &OpenAdapters<Workspace>) -> BTreeMap<String, RangeManifest> {
    let mut diagnoses = BTreeMap::<String, RangeManifest>::new();
    let mut known = BTreeMap::<String, Box<DiagnosticRevision>>::new();
    let questions = |told: &DiagnosticRevision| {
        format!("{:?}", (&told.episode.analysis, &told.episode.issue, &told.episode.source_reads))
    };
    for range in local.recovery.committed_ranges().await.unwrap() {
        let Some(sample) = settled_diagnostic_parent(&range.source) else { continue };
        let sample = sample.capture.observation_id.clone();
        let changed = revisions(local, &range).await;
        match diagnoses.entry(sample) {
            Entry::Vacant(first) => {
                first.insert(range);
            }
            Entry::Occupied(again) => {
                let sample = again.key();
                assert!(!changed.is_empty(), "{sample} was analyzed twice");
                for told in &changed {
                    let before = &known[&told.episode.id];
                    assert_eq!(told.episode.last_seen_at, before.episode.last_seen_at, "{sample} was analyzed twice");
                    assert_ne!(questions(told), questions(before), "{sample} was analyzed twice");
                }
            }
        }
        known.extend(changed.into_iter().map(|told| (told.episode.id.clone(), told)));
    }
    diagnoses
}

#[derive(Debug)]
pub(super) struct Diagnosis {
    pub(super) sampled: Instant,
    pub(super) records: u64,
    pub(super) refusals: BTreeSet<DiagnosisRefusal>,
}

impl Shard<Samples> {
    /// The diagnosis of every sample that a database gave until then, from the archive.
    pub(super) async fn diagnoses(&self, database: &str, until: Instant) -> Vec<Diagnosis> {
        let mut diagnoses = diagnoses_by_sample(&self.local).await;
        let taken = self.log.taken.lock().unwrap();
        let taken = taken[database].iter().filter(|(at, _)| *at < until);
        let diagnosed = taken.map(|(at, id)| {
            let found = diagnoses.remove(id).unwrap_or_else(|| panic!("{database} has no diagnosis after {at:?}"));
            let SourceObservation::Diagnostics(found) = found.source.observation else { panic!("not a diagnosis") };
            Diagnosis { sampled: *at, records: found.records.into(), refusals: found.refusals }
        });
        diagnosed.collect()
    }
}
