use super::*;
use crate::{
    activity::{ActivityBlockingStatus, ActivityCounters, RunKey, RunningRequest},
    batch_id,
    custody::{EvidenceOrigin, REPRESENTATION_VERSION},
};
use culprit_model::{
    ActivityKey, Counter, DatabaseIdentity, NativeActivityIdentity, SharedResourceIdentity, SharedResourceKind,
    SourceContinuity,
    coverage::{HiddenStart, StateSourceCoverage, UnplacedAnswer},
    identity::{CaptureIdentity, CaptureRevision, SessionLifecycle},
    plan::PayloadUnavailable,
    test_support::profile::{self, PROFILE},
};
use std::convert::Infallible;

/// What the server calls the plan.
#[derive(Clone, PartialEq)]
pub(crate) struct Plan(Option<&'static str>);

impl NativeSessionDetails for Plan {
    fn fits_engine(&self, _: &EngineId) -> bool {
        true
    }
    fn is_valid_in<Host>(&self, _: &ActivitySessionContext<Host>, _: &ActivityKey, _: bool) -> bool {
        true
    }
    fn has_established_generation(&self, key: &ActivityKey) -> bool {
        !key.session.generation.is_empty()
    }
    fn open_transaction(&self) -> Option<&str> {
        None
    }
    fn history_name(&self) -> Option<NativeIdentity> {
        None
    }
    fn remembers_ended_work(&self) -> bool {
        false
    }

    fn query_memory(&self) -> Option<&[crate::activity::QueryMemory]> {
        None
    }

    fn transaction_log(&self) -> Option<crate::activity::TransactionLog> {
        None
    }
    fn plan_id(&self) -> Option<&str> {
        self.0
    }
    fn run_keys(&self, _: RunningRequest<'_>) -> Vec<RunKey> {
        vec![]
    }
    fn works_for(
        &self,
    ) -> Option<(culprit_model::derived_diagnosis::DerivedPartKind, crate::derived_diagnosis::responsibility::PartName)>
    {
        None
    }
    fn hide_for_sharing(&mut self) {}
}

/// This engine names a statement or nothing.
impl RequestSession for Plan {
    fn profile_for_engine(engine: &EngineId) -> Option<&'static Profile> {
        (*engine == profile::ID).then_some(&PROFILE)
    }
    fn waits_between_statements(_: &EngineId) -> bool {
        false
    }
    fn reads_one_as_a_chain(_: &EngineId) -> bool {
        false
    }
}

pub(crate) type Point = RequestPoint<Plan, Infallible>;
type Request = ActivityRequestFocus<Point>;

/// A request that a poll saw at 10:00:00 and that had run for so long by then.
pub(crate) fn request(database: &str, query: Option<&str>, plan: Option<&'static str>, ran_ms: Option<u64>) -> Request {
    let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "first".into() };
    let key = ActivityKey { session: named("42"), request: Some(named("0")), transaction: None };
    let engine = profile::ID;
    let revision = CaptureRevision { outbox_id: "box".into(), owner_epoch: "1".into(), sequence: "1".into() };
    Request {
        parent: DiagnosticEvidenceRef {
            origin: EvidenceOrigin::Capture,
            batch_id: batch_id("poll", TelemetryStream::ActivityObservations).unwrap(),
            capture: CaptureIdentity { observation_id: "poll".into(), revision: Some(revision) },
            manifest_sha256: digest(b"manifest").into(),
            source_scope_id: digest(b"scope"),
            stream: TelemetryStream::ActivityObservations,
            native_key: NativeRecordIdentity::Activity(key.clone()),
            record_id: digest(b"record").into(),
            payload_sha256: digest(b"payload").into(),
            representation_version: REPRESENTATION_VERSION,
            row_ordinal: 0,
        },
        target: CollectionTarget::Database(DatabaseIdentity::server(engine, database, "db.example.test", 1000, None)),
        partition: SourcePartition::Target,
        database_writable: Some(true),
        source: "activity".into(),
        epoch: Some("started".into()),
        original_observed_at: "2026-11-13T10:00:00Z".into(),
        original: RequestPoint {
            session_context: Some(Box::new(ActivitySessionContext {
                lifecycle: SessionLifecycle::Running,
                login_age_ms: None,
                last_request_end_age_ms: None,
                client_library: None,
                client_process_id: None,
                native: Some(Box::new(Plan(plan))),
            })),
            blocking_status: ActivityBlockingStatus::Known,
            waiting_on_lock: None,
            key,
            idle: false,
            scope: ActivityScopeBasis::RequestDatabase,
            state: "running".into(),
            database: Some(database.into()),
            command: None,
            last_request_age_ms: None,
            open_transactions: None,
            elapsed_ms: ran_ms.map(Counter::new),
            transaction_age_ms: None,
            session_counters: ActivityCounters::default(),
            request_counters: Some(ActivityCounters::default()),
            wait: None,
            query_hash: query.map(str::to_owned),
            statement_identity: None,
            code: None,
            client: None,
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            previous: None,
            statement_maintenance: None,
        },
        statement_identity: None,
    }
}

/// A request with a statement, that waits for a lock or for nothing.
pub(crate) fn named_request(waits_for_a_lock: bool) -> Request {
    let mut request = request("orders", Some("query"), Some("plan"), Some(60_000));
    request.statement_identity = Some(NativeIdentity::new("read orders"));
    request.original.statement_identity = request.statement_identity.clone();
    request.original.waiting_on_lock = Some(waits_for_a_lock);
    assert!(request.is_valid());
    request
}

/// The same request, seen by a poll that looked at everybody on its server.
pub(crate) fn request_of_a_server(epoch: &str) -> Request {
    let mut request = named_request(true);
    request.partition = server("one", Some(epoch));
    request.target = CollectionTarget::Shared(request.partition.member().unwrap().clone());
    request.epoch = Some(epoch.into());
    request.database_writable = None;
    request.original.scope = ActivityScopeBasis::InstanceMember;
    request
}

/// Otherwise the question goes to whoever has the same session number on another server or after a restart.
#[test]
fn a_question_is_about_a_whole_server_only_if_its_poll_named_the_server_and_its_run() {
    let asked = request_of_a_server("started");
    assert!(asked.is_valid());
    let of = |partition: &SourcePartition, scope| RequestSubject::of(&asked.target, partition, scope);
    let everybody = ActivityScopeBasis::InstanceMember;
    assert_eq!(of(&asked.partition, everybody), Some(RequestSubject::Server));
    assert_eq!(of(&asked.partition, ActivityScopeBasis::RequestDatabase), None, "a poll of one database");
    assert_eq!(of(&server("one", None), everybody), None, "nobody knows its run");
    assert_eq!(of(&server("two", Some("started")), everybody), None, "another server");
    let with_a_role = Request { database_writable: Some(true), ..asked.clone() };
    assert!(!with_a_role.is_valid(), "only a database is writable or not");
}

/// A request can go on in another database. After the poll of a database, that is somebody else's work.
#[test]
fn a_later_row_of_a_request_keeps_the_database_only_if_the_question_is_about_one() {
    let works_in = |asked: &Request, database: &str| {
        asked.keeps_its_subject(&Point { database: Some(database.into()), ..asked.original.clone() })
    };
    let of_a_database = named_request(true);
    assert!(works_in(&of_a_database, "orders") && !works_in(&of_a_database, "archive"));
    let of_a_server = request_of_a_server("started");
    assert!(works_in(&of_a_server, "orders") && works_in(&of_a_server, "archive"));
}

/// A server that was started again gives the same numbers to other sessions.
#[test]
fn only_the_same_run_of_a_server_answers_about_one_of_its_requests() {
    let asked = request_of_a_server("started");
    let answers = |epoch| {
        let read = poll(server("one", Some(epoch)), Some(epoch));
        asked.matches_target_partition(&Poll { target: asked.target.clone(), ..read })
    };
    assert!(answers("started") && !answers("started again"));
}

/// A session that came from the database can work anywhere, so its page can belong to any database.
#[test]
fn who_holds_a_page_is_asked_only_for_a_request_that_works_there_and_waits_for_this_page() {
    let page =
        |name: &str| ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new(name) };
    let asks = |scope, waits_for: &str| {
        let mut participant = named_request(true);
        participant.original.scope = scope;
        participant.original.wait = Some(crate::activity::ActivityWait {
            class: None,
            identified_resources: vec![page(waits_for)],
            native_type: Some("PAGE".into()),
            elapsed_ms: Some(Counter::new(25)),
            owners: vec![],
            resources: None,
        });
        assert!(participant.is_valid());
        ActivityWaitFocus { participant, resource: page("5:1:128") }.is_valid()
    };
    assert!(asks(ActivityScopeBasis::RequestDatabase, "5:1:128"));
    assert!(!asks(ActivityScopeBasis::SessionDatabase, "5:1:128"), "nobody knows where it works");
    assert!(!asks(ActivityScopeBasis::RequestDatabase, "5:1:129"), "it waits for another page");
}

/// Otherwise nobody looks for who blocks a request, or the server is asked who blocks one that waits for nobody.
#[test]
fn only_a_request_that_waits_for_others_starts_a_chain() {
    assert!(named_request(true).starts_a_chain());
    assert!(!named_request(false).starts_a_chain());
}

const READ_AT: &str = "2026-11-13T09:59:30Z";

#[test]
fn requests_do_the_same_only_with_the_same_statement_and_plan_in_the_same_database() {
    let same = |database, query, plan| request(database, query, plan, Some(60_000));
    let asked = same("orders", Some("query"), Some("plan"));
    for (other, the_same) in [
        (same("orders", Some("query"), Some("plan")), true),
        (same("orders", Some("query"), Some("another plan")), false),
        (same("orders", Some("another query"), Some("plan")), false),
        // The same text can have other tables there.
        (same("archive", Some("query"), Some("plan")), false),
        (same("orders", Some("query"), None), false),
        (same("orders", None, Some("plan")), false),
    ] {
        let work = (&other.original.database, &other.original.query_hash);
        assert_eq!(other.did_the_same(&asked, READ_AT), the_same, "{work:?}");
    }
}

/// Two requests that both name no plan aren't the same because of that, and neither is a request with itself.
#[test]
fn an_unknown_plan_is_never_the_same_one() {
    let unknown = request("orders", Some("query"), None, Some(60_000));
    assert!(!unknown.did_the_same(&unknown, READ_AT));
}

/// The poll saw it at 10:00:00, half a minute after the read.
#[test]
fn a_request_that_began_after_the_read_was_not_seen_by_it() {
    let asked = request("orders", Some("query"), Some("plan"), Some(90_000));
    for (ran_ms, seen) in [(Some(60_000), true), (Some(30_000), true), (Some(29_999), false), (None, false)] {
        let other = request("orders", Some("query"), Some("plan"), ran_ms);
        assert_eq!(other.did_the_same(&asked, READ_AT), seen, "it ran for {ran_ms:?} ms");
    }
    assert!(!asked.did_the_same(&asked, "no time"));
}

#[test]
fn a_native_wait_belongs_to_named_work_on_the_request_database_and_instance_only() {
    let mut focus = request("orders", Some("hash"), None, Some(50));
    focus.partition = server("first", focus.epoch.as_deref());
    focus.original.wait = Some(crate::activity::ActivityWait {
        class: None,
        identified_resources: vec![],
        native_type: Some("IO".into()),
        elapsed_ms: Some(Counter::new(25)),
        owners: vec![],
        resources: None,
    });
    // The query hash alone does not name this execution.
    assert_eq!(focus.named_local_wait_type(), None);
    focus.original.statement_identity = Some(NativeIdentity::new("read orders"));
    assert_eq!(focus.named_local_wait_type(), Some("IO"));
    focus.original.scope = ActivityScopeBasis::SessionDatabase;
    assert_eq!(focus.named_local_wait_type(), None);
    focus.original.scope = ActivityScopeBasis::RequestDatabase;
    focus.partition = SourcePartition::Target;
    assert_eq!(focus.named_local_wait_type(), None);
}

fn server(name: &str, epoch: Option<&str>) -> SourcePartition {
    let member = SharedResourceIdentity {
        engine: profile::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("deployment"),
        native: NativeIdentity::new(name),
    };
    SourcePartition::InstanceLocal { member: Some(member), epoch: epoch.map(str::to_owned) }
}

/// The poll that showed the request, as its capture has it.
struct Poll {
    target: CollectionTarget,
    partition: SourcePartition,
    snapshot: ActivitySnapshotDescription,
}

impl crate::source_observation::CollectionSource for Poll {
    type Observation = ActivitySnapshotDescription;
    fn observation(&self) -> &Self::Observation {
        &self.snapshot
    }
    fn source_name(&self) -> &str {
        "activity"
    }
    fn continuity(&self) -> &SourceContinuity {
        &SourceContinuity::Unverified
    }
    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        (&self.target, &self.partition)
    }
    fn partition_is_consistent(&self) -> bool {
        true
    }
}

impl ActivityFocusSource for Poll {
    fn activity_snapshot(&self) -> Option<&ActivitySnapshotDescription> {
        Some(&self.snapshot)
    }
    fn original_activity(&self) -> Option<OriginalActivity<'_>> {
        Some(OriginalActivity { source: "activity", scope_id: digest(b"scope"), snapshot: &self.snapshot })
    }
}

/// A whole poll of this server at 10:00:00. Without the start of the run, the server hides it.
fn poll(partition: SourcePartition, epoch: Option<&str>) -> Poll {
    let answer = UnplacedAnswer::new("started_at", None).needs("SEE THE START");
    let mut snapshot = crate::activity::tests::description(1, true);
    snapshot.epoch = epoch.map(str::to_owned);
    snapshot.database_writable = Some(true);
    snapshot.observed_from = "2026-11-13T10:00:00Z".into();
    snapshot.at = snapshot.observed_from.clone();
    snapshot.observed_until = "2026-11-13T10:00:01Z".into();
    snapshot.coverage.hidden_start = epoch.is_none().then(|| Box::new(HiddenStart { answer, ran_since: None }));
    assert!(snapshot.is_valid());
    Poll { target: request("orders", None, None, None).target, partition, snapshot }
}

/// What a question about this poll's request takes along.
fn asked(poll: &Poll) -> std::result::Result<Request, MissingIdentity> {
    let mut row = request("orders", Some("query"), Some("plan"), Some(60_000));
    row.original.statement_identity = Some(NativeIdentity::new("read orders"));
    ActivityRequestFocus::from_original(poll, &row.original, &row.parent).unwrap()
}

/// The server says once when it was started, or it hides that, or an engine has one name for all of its servers.
fn known_servers() -> [Poll; 3] {
    [
        poll(server("one", Some("started")), Some("started")),
        poll(server("one", None), None),
        poll(SourcePartition::Target, Some("started")),
    ]
}

#[test]
fn a_question_about_a_request_starts_from_each_poll_that_knows_its_server_or_says_that_it_hides_its_start() {
    for poll in known_servers() {
        let question = asked(&poll).unwrap_or_else(|missing| panic!("{:?}: {missing:?}", poll.partition));
        assert!(question.is_valid());
        assert_eq!((&question.partition, &question.epoch), (&poll.partition, &poll.snapshot.epoch));
    }
    // Nobody knows whether the next read asks the same run. The reader is told what's missing.
    let mut silent = poll(server("one", None), None);
    silent.snapshot.coverage = StateSourceCoverage::observed("activity".into(), 1, false);
    assert_eq!(asked(&silent).err(), Some(MissingIdentity::Epoch));
    let mut unnamed = poll(SourcePartition::InstanceLocal { member: None, epoch: None }, Some("started"));
    assert_eq!(asked(&unnamed).err(), Some(MissingIdentity::Member));
    unnamed.partition = server("one", None);
    assert_eq!(asked(&unnamed).err(), Some(MissingIdentity::Epoch));
}

/// Otherwise the answer is about somebody who got the same session number after a restart.
#[test]
fn a_question_belongs_only_to_the_poll_of_the_same_run_that_showed_its_request() {
    let is_from = |question: &Request, poll: &Poll| {
        let row = Point { statement_identity: question.statement_identity.clone(), ..request_row() };
        question.matches_parent(poll, &row, &question.parent)
    };
    for poll in known_servers() {
        assert!(is_from(&asked(&poll).unwrap(), &poll), "{:?}", poll.partition);
    }
    let question = asked(&poll(SourcePartition::Target, Some("started"))).unwrap();
    assert!(!is_from(&question, &poll(SourcePartition::Target, Some("started again"))));

    // The poll has the same run as the question: none that anybody knows. It must also say that the server hides it.
    let hidden = asked(&poll(server("one", None), None)).unwrap();
    let mut silent = poll(server("one", None), None);
    silent.snapshot.coverage = StateSourceCoverage::observed("activity".into(), 1, false);
    assert!(silent.snapshot.is_valid() && !is_from(&hidden, &silent));
}

/// An answer that hides its start had to show before that it's from the same run. Work that a copy has to redo keeps no
/// session that could show it.
#[test]
fn an_answer_about_a_request_comes_from_its_server_which_can_hide_its_start_both_times() {
    let read_at = |partition: SourcePartition| NativeReadContext {
        target: request("orders", None, None, None).target,
        partition,
        observed_from: "2026-11-13T10:01:00Z".into(),
        observed_until: "2026-11-13T10:01:01Z".into(),
        database_writable: Some(true),
    };
    let (known, hidden) = (server("one", Some("started")), server("one", None));
    let about_known = asked(&poll(known.clone(), Some("started"))).unwrap();
    let about_hidden = asked(&poll(hidden.clone(), None)).unwrap();

    assert!(about_known.matches_original_scope(&read_at(known.clone())));
    assert!(about_hidden.matches_original_scope(&read_at(hidden.clone())));
    assert!(about_known.original_recovery_request(&read_at(known.clone())).is_some());
    assert!(about_hidden.original_recovery_request(&read_at(hidden.clone())).is_none());

    assert!(!about_known.matches_original_scope(&read_at(hidden.clone())));
    assert!(!about_hidden.matches_original_scope(&read_at(known)));
    assert!(!about_hidden.matches_original_scope(&read_at(server("another", None))));
    let copy = NativeReadContext { database_writable: Some(false), ..read_at(hidden) };
    assert!(!about_hidden.matches_original_scope(&copy));
}

fn request_row() -> Point {
    request("orders", Some("query"), Some("plan"), Some(60_000)).original
}

#[test]
fn a_question_names_one_request_of_one_run_of_its_server() {
    let valid = || asked(&poll(server("one", Some("started")), Some("started"))).unwrap();
    let changed = |change: fn(&mut Request)| {
        let mut question = valid();
        change(&mut question);
        question.is_valid()
    };
    assert!(changed(|_| ()));
    let of_another_session = |question: &mut Request| {
        let NativeRecordIdentity::Activity(key) = &mut question.parent.native_key else { unreachable!() };
        key.session.id = "43".into();
    };
    assert!(!changed(of_another_session), "its row is another session's");
    assert!(!changed(|question| question.epoch = Some("started again".into())), "another run than its server's");
    let of_an_unknown_server = |question: &mut Request| {
        question.partition = SourcePartition::InstanceLocal { member: None, epoch: question.epoch.clone() };
    };
    assert!(!changed(of_an_unknown_server), "a run, and nobody knows of which server");
    assert!(!changed(|question| question.epoch = None), "no run, though its server names it");
    let of_nobody = |question: &mut Request| (question.partition, question.epoch) = (SourcePartition::Target, None);
    assert!(!changed(of_nobody), "no run and no server");
}
