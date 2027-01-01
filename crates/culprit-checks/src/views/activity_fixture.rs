//! One read of the sessions on a small server, for the views that explain it.
use culprit_check_kit::test_support::profile::{ID, PROFILE};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, CaptureIdentity, CaptureRevision, Counter, DatabaseIdentity, Engine, EngineId,
    EngineOwners, MeasurementScope, NativeActivityIdentity, Profile, Result, SourceContinuity,
    coverage::StateSourceCoverage,
    dialect::StatementMaintenance,
    identity::{NativeIdentity, SessionLifecycle, SharedResourceIdentity, SharedResourceKind},
    plan::{DefinitionPayload, digest},
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityPopulation, ActivitySnapshotDescription, ActivityWaitOwner, CaptureExport,
    CollectionTarget, DiagnosticEvidenceRef, EXPORT_FORMAT_VERSION, ExportedRecord, NativeRecordIdentity,
    REPRESENTATION_VERSION, RetainedRecord, SourcePartition, TelemetryStream,
    activity::{
        ActivityBlockingFocusResult, ActivityCounters, ActivityFocusSource, ActivityFrameEvidence, ActivityFrameRow,
        ActivityFrameSource, ActivityLock, ActivityRequestFocus, ActivitySessionContext, ActivityWait, LockWait,
        NativeSessionDetails, OriginalActivity, RequestPoint, RequestSession, RunKey, RunningRequest,
    },
    batch_id,
    captured_snapshot::{CapturedSource, CapturedStreamRows},
    source_observation::CollectionSource,
};
use serde::Serialize;

const SOURCE: &str = "fixture-activity";

/// A session whose generation the server vouches for, or not.
#[derive(Clone, Debug, PartialEq, Serialize, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub(super) struct Session {
    established: bool,
    transaction: Option<String>,
}

impl NativeSessionDetails for Session {
    fn fits_engine(&self, engine: &EngineId) -> bool {
        *engine == ID
    }
    fn is_valid_in<Host>(&self, _: &ActivitySessionContext<Host>, _: &ActivityKey, _: bool) -> bool {
        true
    }
    fn has_established_generation(&self, _: &ActivityKey) -> bool {
        self.established
    }
    fn open_transaction(&self) -> Option<&str> {
        self.transaction.as_deref()
    }
    fn history_name(&self) -> Option<NativeIdentity> {
        None
    }
    fn remembers_ended_work(&self) -> bool {
        false
    }

    fn query_memory(&self) -> Option<&[culprit_protocol::activity::QueryMemory]> {
        None
    }

    fn transaction_log(&self) -> Option<culprit_protocol::activity::TransactionLog> {
        None
    }
    fn plan_id(&self) -> Option<&str> {
        None
    }
    fn run_keys(&self, _: RunningRequest<'_>) -> Vec<RunKey> {
        vec![]
    }
    fn works_for(
        &self,
    ) -> Option<(
        culprit_model::derived_diagnosis::DerivedPartKind,
        culprit_protocol::derived_diagnosis::responsibility::PartName,
    )> {
        None
    }
    fn hide_for_sharing(&mut self) {}
}

impl RequestSession for Session {
    fn profile_for_engine(_: &EngineId) -> Option<&'static Profile> {
        Some(&PROFILE)
    }
    fn waits_between_statements(_: &EngineId) -> bool {
        false
    }
    fn reads_one_as_a_chain(_: &EngineId) -> bool {
        false
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub(super) struct Lock;

impl ActivityLock for Lock {
    fn is_valid_for_lock<Native>(&self, _: &ActivityKey, _: &LockWait<Native>) -> bool {
        true
    }
}

pub(super) type Point = RequestPoint<Session, Lock>;

#[derive(Clone, Debug, PartialEq, Serialize, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub(super) struct Source {
    pub(super) target: CollectionTarget,
    pub(super) partition: SourcePartition,
    pub(super) snapshot: ActivitySnapshotDescription,
    continuity: SourceContinuity,
}

impl CollectionSource for Source {
    type Observation = ActivitySnapshotDescription;
    fn observation(&self) -> &Self::Observation {
        &self.snapshot
    }
    fn source_name(&self) -> &str {
        SOURCE
    }
    fn continuity(&self) -> &SourceContinuity {
        &self.continuity
    }
    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        (&self.target, &self.partition)
    }
    fn partition_is_consistent(&self) -> bool {
        true
    }
}

impl ActivityFocusSource for Source {
    fn activity_snapshot(&self) -> Option<&ActivitySnapshotDescription> {
        Some(&self.snapshot)
    }
    fn original_activity(&self) -> Option<OriginalActivity<'_>> {
        Some(OriginalActivity { source: SOURCE, scope_id: "scope".into(), snapshot: &self.snapshot })
    }
}

impl ActivityFrameSource<Point> for Source {
    type NativeLock = Lock;
    fn accepts_activity_lock(&self, _: &Lock) -> bool {
        true
    }
    fn validate_activity_row(&self, _: &Point) -> Result<()> {
        Ok(())
    }
    fn focused_blocking(&self) -> Option<&ActivityBlockingFocusResult<Point>> {
        None
    }
    fn observed_blocking(&self) -> Option<&ActivityBlockingFocusResult<Point>> {
        None
    }
}

impl CapturedSource for Source {
    type Record = Record;
    fn selected_streams(&self) -> Result<&[TelemetryStream]> {
        Ok(&[TelemetryStream::ActivityObservations])
    }
    fn snapshot_population(&self) -> Result<CapturedStreamRows> {
        Ok(CapturedStreamRows { stream: TelemetryStream::ActivityObservations, rows: self.snapshot.observations })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub(super) struct Record(Point);

impl From<Point> for Record {
    fn from(point: Point) -> Self {
        Self(point)
    }
}

impl CaptureExport for Record {
    type Source = Source;
    fn export(_: &Source, capture: &CaptureIdentity, record: Self) -> Result<ExportedRecord<Self>> {
        Ok(ExportedRecord {
            format_version: EXPORT_FORMAT_VERSION,
            representation_version: REPRESENTATION_VERSION,
            capture: capture.clone(),
            batch_id: batch_id(&capture.observation_id, record.stream())?,
            record_id: Some(digest(record.0.key.session.id.as_bytes()).into()),
            record,
        })
    }
    fn export_in(source: &Source, capture: &CaptureIdentity, record: Self, _: Engine) -> Result<ExportedRecord<Self>> {
        Self::export(source, capture, record)
    }
}

impl RetainedRecord for Record {
    fn receipt_scope_id(_: &Source) -> Result<String> {
        Ok(digest(b"scope"))
    }
    fn declared_population(source: &Source) -> Option<CapturedStreamRows> {
        source.snapshot_population().ok()
    }
    fn source_owner(_: &Source) -> EngineId {
        ID
    }
    fn stream(&self) -> TelemetryStream {
        TelemetryStream::ActivityObservations
    }
    fn native_identity(&self) -> NativeRecordIdentity {
        NativeRecordIdentity::Activity(self.0.key.clone())
    }
    fn is_valid(&self) -> bool {
        self.0.is_valid()
    }
    fn measurement_references_resolved(&self) -> Option<bool> {
        None
    }
    fn validate_retained(&self, _: &Source) -> Result<()> {
        Ok(())
    }
}

fn identity(id: &str) -> NativeActivityIdentity {
    NativeActivityIdentity { id: id.into(), generation: format!("since-{id}") }
}

/// A session that runs its first request.
pub(super) fn running(session: &str) -> Point {
    request(session, "0")
}

pub(super) fn request(session: &str, request: &str) -> Point {
    let key = ActivityKey { session: identity(session), request: Some(identity(request)), transaction: None };
    let context = ActivitySessionContext {
        lifecycle: SessionLifecycle::Running,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(Session { established: true, transaction: None })),
    };
    Point {
        session_context: Some(Box::new(context)),
        blocking_status: ActivityBlockingStatus::Known,
        waiting_on_lock: Some(false),
        key,
        idle: false,
        scope: ActivityScopeBasis::RequestDatabase,
        state: "running".into(),
        database: Some("orders".into()),
        command: None,
        last_request_age_ms: None,
        open_transactions: None,
        elapsed_ms: Some(Counter::new(5)),
        transaction_age_ms: None,
        session_counters: ActivityCounters::default(),
        request_counters: Some(ActivityCounters::default()),
        wait: None,
        query_hash: None,
        statement_identity: Some(NativeIdentity::new(format!("statement-{session}-{request}"))),
        code: None,
        client: None,
        statement: DefinitionPayload::sql_with_grammar("SELECT 1", PROFILE.grammar()),
        previous: None,
        statement_maintenance: Some(StatementMaintenance::OtherStatement),
    }
}

/// A session with a transaction or nothing at all, and no request.
pub(super) fn quiet(session: &str) -> Point {
    let mut point = running(session);
    (point.key.request, point.request_counters, point.statement_identity) = (None, None, None);
    (point.idle, point.elapsed_ms, point.statement_maintenance) = (true, None, None);
    point
}

/// A session the server no longer vouches for: another one may have taken its number.
pub(super) fn replaced(mut point: Point) -> Point {
    point.session_context.as_mut().unwrap().native = Some(Box::new(Session { established: false, transaction: None }));
    point
}

pub(super) fn in_transaction(mut point: Point, transaction: &str) -> Point {
    let native = Session { established: true, transaction: Some(transaction.into()) };
    point.session_context.as_mut().unwrap().native = Some(Box::new(native));
    point
}

pub(super) fn owner(session: &str) -> ActivityWaitOwner {
    let identity = identity(session);
    ActivityWaitOwner::Session { id: identity.id, generation: Some(identity.generation) }
}

/// The request waits for a lock that these owners hold.
pub(super) fn waiting(mut point: Point, owners: Vec<ActivityWaitOwner>) -> Point {
    point.waiting_on_lock = Some(true);
    point.wait = Some(ActivityWait {
        class: None,
        identified_resources: Vec::new(),
        native_type: Some("lock".into()),
        elapsed_ms: Some(Counter::new(1)),
        owners,
        resources: None,
    });
    point
}

/// A complete read of this many rows from one server process.
pub(super) fn source(rows: usize) -> Source {
    let native = |id: &str| NativeIdentity::new(id);
    let member = SharedResourceIdentity {
        engine: ID,
        kind: SharedResourceKind::Instance,
        namespace: native("host"),
        native: native("node"),
    };
    Source {
        target: DatabaseIdentity::server(ID, "orders", "db.invalid", 1000, None).into(),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("started".into()) },
        snapshot: ActivitySnapshotDescription {
            epoch: Some("started".into()),
            database_writable: Some(true),
            observed_from: "2026-10-11T12:00:00Z".into(),
            observed_until: "2026-10-11T12:00:01Z".into(),
            at: "2026-10-11T12:00:00.5Z".into(),
            scope: MeasurementScope::Database,
            population: ActivityPopulation::UserSessionsCurrentRequestsAndBlockers,
            native_rows: rows as u32,
            counted: Default::default(),
            observations: rows as u32,
            coverage: StateSourceCoverage::collected(SOURCE.into(), rows as u32),
        },
        continuity: SourceContinuity::Unverified,
    }
}

/// What the views read: the rows in the read's own order, and whether all of them came back.
pub(super) fn frame<'a>(
    source: &'a Source,
    rows: &'a [Point],
    complete: bool,
) -> ActivityFrameEvidence<'a, Point, Source> {
    ActivityFrameEvidence::census(source, rows, complete).unwrap()
}

/// The first revision of a read that was recorded under this name.
pub(super) fn capture(name: &str) -> CaptureIdentity {
    let revision = CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: "1".into() };
    CaptureIdentity { observation_id: name.into(), revision: Some(revision) }
}

/// One receipt for each row of a read that was recorded.
pub(super) fn receipts(source: &Source, rows: &[Point]) -> Vec<DiagnosticEvidenceRef> {
    let capture = capture("read");
    let receipt = |(row, ordinal): (&Point, u32)| {
        let record = Record::export(source, &capture, row.clone().into()).unwrap();
        DiagnosticEvidenceRef::from_export(source, &digest(b"manifest"), &record, ordinal).unwrap()
    };
    rows.iter().zip(0..).map(receipt).collect()
}

/// A later question about the first request of the read.
pub(super) fn focus(source: &Source, rows: &[Point]) -> ActivityRequestFocus<Point> {
    let original = rows[0].clone();
    ActivityRequestFocus {
        parent: receipts(source, rows).remove(0),
        target: source.target.clone(),
        partition: source.partition.clone(),
        database_writable: Some(true),
        source: SOURCE.into(),
        epoch: Some("started".into()),
        original_observed_at: source.snapshot.at.clone(),
        statement_identity: original.statement_identity.clone(),
        original,
    }
}

/// The recorded read, with its rows bound to these receipts.
pub(super) fn recorded<'a>(
    source: &'a Source,
    rows: &'a [Point],
    receipts: &'a [DiagnosticEvidenceRef],
    complete: bool,
) -> ActivityFrameEvidence<'a, Point, Source> {
    let bind = |(observation, reference)| ActivityFrameRow { observation, reference: Some(reference) };
    let rows: Vec<_> = rows.iter().zip(receipts).map(bind).collect();
    ActivityFrameEvidence::new(source, &rows, complete).unwrap()
}
