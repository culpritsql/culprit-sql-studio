//! An engine that doesn't exist, so the blocking rules are tested without any real engine's words.

use std::{borrow::Cow, collections::BTreeMap, convert::Infallible};

use culprit_check_kit::incident_limit::{DeclaredTrouble, IncidentLimit, Trouble, WaitLimit};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, CaptureIdentity, CaptureRevision, Counter, EngineId, MeasurementScope,
    NativeActivityIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, StateSourceCoverage,
    derived_diagnosis::{DerivedPartKind, DerivedUnseen},
    identity::{
        BlockingRequestState, DatabaseIdentity, FocusedRequestBinding, FocusedRequestMembership, SessionLifecycle,
    },
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    profile::{ClassifiedLockKind, LockScope, UNKNOWN_SESSION_STATE},
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityPopulation, ActivitySnapshotDescription, ActivityWaitOwner, DiagnosticCaptureRef,
    DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity, REPRESENTATION_VERSION, SourcePartition,
    TelemetryStream, UnknownWaitOwner,
    activity::{
        ActivityBlockingFocusResult, ActivityIndex, ActivityLock, ActivityRequestFocus, ActivitySessionContext,
        ActivityWait, ActivityWaitClass, BlockingClosureDescription, BlockingClosureStatus, ChainRead, CountedWaiters,
        MemoryQueue, NativeSessionDetails, QueryMemory, RequestPoint, RunKey, RunningRequest, TransactionLog,
        UnnamedWaiters,
    },
    batch_id,
    blocking::{BlockingClassifier, Contended, HeadKind},
    derived_diagnosis::responsibility::PartName,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::{Asks, Trigger},
};

pub(crate) use culprit_check_kit::test_support::ANYBODY;

pub(crate) struct MadeUpEngine {
    /// Whether the wait a session reports names the lock it waits for.
    pub waits_name_locks: bool,
}

pub(crate) const ENGINE: MadeUpEngine = MadeUpEngine { waits_name_locks: true };

impl BlockingClassifier for MadeUpEngine {
    fn session_wait_reports_lock_type(&self) -> bool {
        self.waits_name_locks
    }

    fn classify_head_state(&self, state: &str, has_transaction_ms: bool) -> HeadKind {
        match state {
            "parked" if has_transaction_ms => HeadKind::IdleInTransaction,
            "parked in transaction" => HeadKind::IdleInTransaction,
            "parked" => HeadKind::Idle,
            UNKNOWN_SESSION_STATE => HeadKind::Unknown,
            _ => HeadKind::Running,
        }
    }

    fn classify_lock(
        &self,
        wait_type: Option<&str>,
        mode: Option<&str>,
        resource: Option<&str>,
    ) -> Option<ClassifiedLockKind> {
        match (wait_type, mode, resource) {
            (Some("CUSTOM_READ_LOCK"), _, _) => Some(ClassifiedLockKind::Shared(LockScope::Row)),
            (_, Some("CUSTOM_WRITE"), Some("TABLE")) => Some(ClassifiedLockKind::Exclusive(LockScope::Table)),
            (_, Some(other), _) => Some(ClassifiedLockKind::NamedMode(other.to_string())),
            _ => None,
        }
    }

    fn is_lock_wait_type(&self, wait_type: &str) -> bool {
        wait_type.starts_with("CUSTOM_")
    }

    fn is_reader_lock_wait(&self, wait_type: &str) -> bool {
        wait_type == "CUSTOM_READ_LOCK"
    }

    fn idle_in_transaction_prevention_advice(&self) -> String {
        "Configure custom_idle_tx_timeout.".into()
    }

    fn prepared_transaction_advice(&self) -> Option<String> {
        Some("End it with CUSTOM ROLLBACK.".into())
    }

    fn reader_lock_advice(&self) -> Option<String> {
        Some("Enable snapshot readers on the custom engine.".into())
    }

    fn start_times_round_to_ms(&self) -> u64 {
        10
    }

    fn lock_can_belong_to_session(&self, wait_type: Option<&str>, resource: Option<&str>) -> bool {
        wait_type == Some("NAMED_LOCK") || resource.is_some_and(|resource| resource.starts_with("NAME"))
    }

    fn is_one_statement(&self, text: &str) -> bool {
        !text.contains(';')
    }
}

/// The wait of one request, for whatever the test says, and from when on it counts.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct WaitsFor(pub Option<Contended>, pub WaitLimit);

/// Any wait that counts from this limit on.
pub(crate) fn made_up_wait(limit: WaitLimit) -> DeclaredTrouble {
    DeclaredTrouble {
        of: TroubleOf::Server,
        limit: IncidentLimit::Wait(limit),
        responsible: culprit_check_kit::who::WORKERS,
        trigger: Trigger::Own(("MadeUp", Asks::OwnReport)),
        over: IncidentRecovery::CompleteScope(AfterRestart::Over),
    }
}

impl Trouble for WaitsFor {
    fn declared(&self) -> DeclaredTrouble {
        made_up_wait(self.1)
    }
    fn shared_trouble(&self) -> Option<Cow<'_, str>> {
        None
    }
    fn contended(&self) -> Option<Contended> {
        self.0.clone()
    }
}

/// This engine names the transaction of a session next to the activity key. It can count those who wait for a session.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Details {
    transaction: Option<String>,
    last_request: Option<[String; 2]>,
    query_memory: Option<Vec<QueryMemory>>,
    transaction_log: Option<TransactionLog>,
    waiters: Option<CountedWaiters>,
    unnamed: Option<UnnamedWaiters>,
    unseen: BTreeMap<String, DerivedUnseen>,
    began_with_request: bool,
    /// The job or the maintenance that the server started the session for.
    works_for: Option<(DerivedPartKind, String)>,
}

impl NativeSessionDetails for Details {
    fn fits_engine(&self, _: &EngineId) -> bool {
        true
    }
    fn is_valid_in<Host>(&self, _: &ActivitySessionContext<Host>, _: &ActivityKey, _: bool) -> bool {
        true
    }
    fn open_transaction(&self) -> Option<&str> {
        self.transaction.as_deref()
    }
    fn last_request(&self) -> Option<(&str, &str)> {
        self.last_request.as_ref().map(|[began, ended]| (began.as_str(), ended.as_str()))
    }

    fn transaction_began_with_request(&self) -> bool {
        self.began_with_request
    }

    fn counted_waiters(&self) -> Option<CountedWaiters> {
        self.waiters
    }

    fn unnamed_waiters(&self) -> Option<UnnamedWaiters> {
        self.unnamed
    }

    fn unseen_owner(&self, owner: &str) -> Option<&DerivedUnseen> {
        self.unseen.get(owner)
    }

    fn history_name(&self) -> Option<NativeIdentity> {
        None
    }

    fn remembers_ended_work(&self) -> bool {
        true
    }

    fn plan_id(&self) -> Option<&str> {
        None
    }

    fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey> {
        RunKey::of_statement(request.query_hash).into_iter().collect()
    }

    fn query_memory(&self) -> Option<&[QueryMemory]> {
        self.query_memory.as_deref()
    }

    fn transaction_log(&self) -> Option<TransactionLog> {
        self.transaction_log
    }
    fn works_for(&self) -> Option<(DerivedPartKind, PartName)> {
        let (kind, name) = self.works_for.as_ref()?;
        Some((*kind, PartName::new(name)))
    }
    fn hide_for_sharing(&mut self) {}
}

/// A captured session. Its lock has no native detail unless a test supplies its own kind of lock.
pub(crate) type Point<Lock = Infallible> = RequestPoint<Details, Lock>;

/// A session running one statement.
pub(crate) fn request<Lock>(id: &str) -> Point<Lock> {
    Point {
        session_context: None,
        blocking_status: ActivityBlockingStatus::Known,
        waiting_on_lock: Some(false),
        key: ActivityKey {
            session: NativeActivityIdentity { id: id.into(), generation: format!("login-{id}") },
            request: Some(NativeActivityIdentity { id: "1".into(), generation: format!("request-{id}") }),
            transaction: None,
        },
        idle: false,
        scope: ActivityScopeBasis::RequestDatabase,
        state: "busy".into(),
        database: Some("shop".into()),
        command: None,
        last_request_age_ms: None,
        open_transactions: None,
        elapsed_ms: Some(culprit_model::Counter::new(4000)),
        transaction_age_ms: None,
        session_counters: Default::default(),
        request_counters: Some(Default::default()),
        wait: None,
        query_hash: None,
        statement_identity: Some(NativeIdentity::new(format!("statement-{id}"))),
        code: None,
        client: None,
        statement: DefinitionPayload::from_redacted_text(format!("SELECT {id}")),
        previous: None,
        statement_maintenance: None,
    }
}

/// A connected session that isn't running anything.
pub(crate) fn idle_session<Lock>(id: &str) -> Point<Lock> {
    let mut point = request(id);
    point.key.request = None;
    point.idle = true;
    point.scope = ActivityScopeBasis::SessionDatabase;
    point.state = "parked".into();
    point.request_counters = None;
    point.statement_identity = None;
    point.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    point
}

/// The text of a statement, if there is one.
pub(crate) fn text_of(sql: &DefinitionPayload) -> Option<&str> {
    match sql {
        DefinitionPayload::Available { text, .. } => Some(text),
        DefinitionPayload::Unavailable { .. } => None,
    }
}

/// The server started the session for this.
pub(crate) fn working_for<Lock>(point: Point<Lock>, kind: DerivedPartKind, name: &str) -> Point<Lock> {
    let details = Details { works_for: Some((kind, name.into())), ..details_of(&point) };
    with_details(point, details)
}

/// Nothing else ran in the transaction before what the session runs or ran last.
pub(crate) fn began_with_request<Lock>(point: Point<Lock>) -> Point<Lock> {
    let details = Details { began_with_request: true, ..details_of(&point) };
    with_details(point, details)
}

/// Says which transaction the session has open.
pub(crate) fn in_transaction<Lock>(point: Point<Lock>, transaction: &str) -> Point<Lock> {
    let details = Details { transaction: Some(transaction.into()), ..details_of(&point) };
    Point { open_transactions: Some(1), ..with_details(point, details) }
}

/// Says when the last request of a session began and ended.
pub(super) fn after_request<Lock>(point: Point<Lock>, began: &str, ended: &str) -> Point<Lock> {
    let details = Details { last_request: Some([began.into(), ended.into()]), ..details_of(&point) };
    with_details(point, details)
}

/// The queue for memory that everybody uses unless a test says otherwise.
pub(crate) const QUEUE: &str = "large";

/// Says how much memory the server has set aside for its statement. Without any it waits for some.
pub(crate) fn with_memory<Lock>(point: Point<Lock>, bytes: u64) -> Point<Lock> {
    with_memory_in(point, Some(QUEUE), bytes)
}

/// The same in another queue, or in one that the server didn't name.
pub(crate) fn with_memory_in<Lock>(point: Point<Lock>, queue: Option<&str>, bytes: u64) -> Point<Lock> {
    with_memory_of(point, queue.map(|id| MemoryQueue { identity: NativeIdentity::new(id), is_concluded: false }), bytes)
}

pub(crate) fn with_memory_of<Lock>(point: Point<Lock>, queue: Option<MemoryQueue>, bytes: u64) -> Point<Lock> {
    let memory = QueryMemory { queue, reserved_bytes: Counter::new(bytes) };
    let details = Details { query_memory: Some(vec![memory]), ..details_of(&point) };
    with_details(point, details)
}

/// A request that waits for the memory to run its query. Nobody blocks it.
pub(crate) fn waits_for_memory<Lock>(id: &str) -> Point<Lock> {
    let mut point = with_memory(request(id), 0);
    waits_on(&mut point, Vec::new());
    point.waiting_on_lock = Some(false);
    let wait = point.wait.as_mut().expect("a wait");
    (wait.class, wait.elapsed_ms) = (Some(ActivityWaitClass::ExecutionGrant), Some(Counter::new(7_000)));
    wait.native_type = Some("QUERY_MEMORY".into());
    point
}

/// Says how much its open transaction has written to the log.
pub(super) fn with_log<Lock>(point: Point<Lock>, bytes: u64, of_current_statement: bool) -> Point<Lock> {
    let log = TransactionLog { bytes: Counter::new(bytes), of_current_statement };
    let details = Details { transaction_log: Some(log), ..details_of(&point) };
    with_details(Point { open_transactions: Some(1), ..point }, details)
}

/// The server counted so many who wait for this session, and how long the longest of them had waited.
pub(crate) fn waited_for<Lock>(point: Point<Lock>, at_least: u32, longest_ms: u64) -> Point<Lock> {
    let longest_ms = (at_least > 0).then(|| Counter::new(longest_ms));
    let details = Details { waiters: Some(CountedWaiters { at_least, longest_ms }), ..details_of(&point) };
    with_details(point, details)
}

/// The server only counted those who wait for a lock, and this request stands for all of them.
pub(crate) fn stands_for<Lock>(point: Point<Lock>, at_least: u32) -> Point<Lock> {
    let waiters = CountedWaiters { at_least, longest_ms: None };
    let unnamed = Some(UnnamedWaiters { waiters, holder: UnknownWaitOwner::LongQueue });
    let details = Details { unnamed, ..details_of(&point) };
    with_details(point, details)
}

/// The request waits for a transaction, and the server said why nobody shows a session for it.
pub(crate) fn behind_unseen<Lock>(point: Point<Lock>, transaction: &str, why: DerivedUnseen) -> Point<Lock> {
    let details = Details { unseen: BTreeMap::from([(transaction.into(), why)]), ..details_of(&point) };
    with_details(point, details)
}

fn details_of<Lock>(point: &Point<Lock>) -> Details {
    let details = point.session_context.as_ref().and_then(|session| session.native.as_deref());
    details.cloned().unwrap_or_default()
}

fn with_details<Lock>(mut point: Point<Lock>, details: Details) -> Point<Lock> {
    let lifecycle = if point.idle { SessionLifecycle::Idle } else { SessionLifecycle::Running };
    point.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(details)),
    }));
    point
}

pub(crate) fn session_owner<Lock>(point: &Point<Lock>) -> ActivityWaitOwner {
    let session = &point.key.session;
    ActivityWaitOwner::Session { id: session.id.clone(), generation: Some(session.generation.clone()) }
}

pub(crate) fn waits_on<Lock>(point: &mut Point<Lock>, owners: Vec<ActivityWaitOwner>) {
    point.waiting_on_lock = Some(true);
    point.wait = Some(ActivityWait {
        class: None,
        identified_resources: vec![],
        native_type: Some("ROW_LOCK".into()),
        elapsed_ms: Some(culprit_model::Counter::new(3000)),
        owners,
        resources: None,
    });
}

/// Every session's generation is established. A test that needs a refusal builds its own index.
pub(crate) fn index<Lock: ActivityLock>(rows: &[Point<Lock>]) -> ActivityIndex<'_, Point<Lock>> {
    ActivityIndex::with_authority(rows, |_| true).unwrap()
}

fn member() -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: ENGINE_ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("lineage"),
        native: NativeIdentity::new("member"),
    }
}

const ENGINE_ID: EngineId = EngineId::from_static("made-up");

pub(crate) fn context() -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(ENGINE_ID, "shop", "made-up.invalid", 1, None).into(),
        partition: SourcePartition::InstanceLocal { member: Some(member()), epoch: Some("started".into()) },
        observed_from: "2026-11-13T11:00:00Z".into(),
        observed_until: "2026-11-13T11:00:00.2Z".into(),
        database_writable: Some(true),
    }
}

pub(crate) fn snapshot() -> ActivitySnapshotDescription {
    ActivitySnapshotDescription {
        epoch: Some("started".into()),
        database_writable: Some(true),
        observed_from: "2026-11-13T11:00:00Z".into(),
        observed_until: "2026-11-13T11:00:00.2Z".into(),
        at: "2026-11-13T11:00:00.1Z".into(),
        scope: MeasurementScope::Database,
        population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
        native_rows: 2,
        counted: Default::default(),
        observations: 2,
        coverage: StateSourceCoverage::observed("blocking".into(), 2, false),
    }
}

/// Every receipt belongs to one capture, as the rows of one frame do.
pub(crate) fn receipt(point: &Point) -> DiagnosticEvidenceRef {
    let stream = TelemetryStream::ActivityObservations;
    let revision = CaptureRevision { outbox_id: digest(b"outbox"), owner_epoch: "1".into(), sequence: "1".into() };
    DiagnosticEvidenceRef {
        origin: Default::default(),
        capture: CaptureIdentity { observation_id: "made-up".into(), revision: Some(revision) },
        manifest_sha256: digest(b"manifest").into(),
        source_scope_id: digest(b"scope"),
        stream,
        native_key: NativeRecordIdentity::Activity(point.key.clone()),
        batch_id: batch_id("made-up", stream).unwrap(),
        record_id: digest(point.key.session.id.as_bytes()).into(),
        payload_sha256: digest(b"payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: point.key.session.id.parse().unwrap(),
    }
}

/// Another read than the one with the rows.
pub(crate) fn capture(id: &str) -> DiagnosticCaptureRef {
    let mut capture = receipt(&request("1")).capture_ref();
    capture.capture.observation_id = id.into();
    capture
}

/// The row of an event, such as a deadlock. It names no session of its own.
pub(crate) fn event_receipt() -> DiagnosticEvidenceRef {
    let stream = TelemetryStream::OperationalSamples;
    DiagnosticEvidenceRef {
        origin: Default::default(),
        native_key: NativeRecordIdentity::Operational { source: "events".into(), key: "1".into() },
        batch_id: batch_id("made-up", stream).unwrap(),
        stream,
        ..receipt(&request("1"))
    }
}

/// One follow-up, with the rows of those who still took part.
pub(crate) fn chain_read<'f>(
    result: &'f ActivityBlockingFocusResult<Point>,
    rows: &'f [Point],
    capture: &'f DiagnosticCaptureRef,
) -> ChainRead<'f, Point> {
    result.read(rows.iter().collect(), "2026-11-13T11:00:02Z", capture)
}

/// The settled answer to "who blocks this request?".
pub(crate) fn focus_on(waiter: &Point) -> ActivityBlockingFocusResult<Point> {
    let context = context();
    ActivityBlockingFocusResult {
        chain: Default::default(),
        focus: ActivityRequestFocus {
            parent: receipt(waiter),
            target: context.target,
            partition: context.partition,
            database_writable: context.database_writable,
            source: "blocking".into(),
            epoch: Some("started".into()),
            original_observed_at: "2026-11-13T10:59:59Z".into(),
            original: waiter.clone(),
            statement_identity: waiter.statement_identity.clone(),
        },
        binding: FocusedRequestBinding::Matched,
        membership: FocusedRequestMembership::Observed,
        request_end: BlockingRequestState::SameStatement,
        closure: BlockingClosureDescription {
            status: BlockingClosureStatus::Observed,
            max_lookups: 1,
            max_depth: 1,
            max_participants: 2,
            missing: None,
        },
    }
}
