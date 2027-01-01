use super::*;
use crate::derived_diagnosis::{
    CaseVerdict, DerivedCase, DerivedConfidence, DerivedDiagnosisDescription, DerivedImpact, DerivedInputReference,
    ListedRing, ListedStatements,
    responsibility::{NamedPart, PartEvidence, PartName, StatementEvidence},
};
use crate::{
    Look, NativeRecordIdentity, TelemetryStream, TransactionWaitOwner,
    activity::{
        ActivitySessionContext, ActivityWait, CodeContent, CodeIdentity, CodePhase, PreviousRequest, RequestCode,
        RunKey, RunningRequest,
    },
    batch_id,
    custody::REPRESENTATION_VERSION,
};
use culprit_model::{
    ActivityScopeBasis, Counter, NativeIdentity, NativePlanIdentity, NativeQueryIdentity,
    derived_diagnosis::{AnsweredStatementKind, DerivedLockBasis, DerivedPartKind, DerivedPlanLink},
    error::{DeclaredRight, SourceRefusal},
    error_detail::CollectionStop,
    finding::Confidence,
    identity::{CaptureIdentity, CaptureRevision, SessionLifecycle},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    time::TelemetryInterval,
    workload::{
        family::{FamilyBasis, FamilyMember, RecordedPeriod, RecordedWork, StatementFamily, StatementId},
        share::{StorageUse, StorageWork},
    },
};
use std::convert::Infallible;

mod records;

type Row = RequestPoint<Details, Infallible>;

/// What an engine says of a session. The tests need nothing but the name of its statement in the query history.
#[derive(Clone, Debug)]
struct Details(&'static str);

impl NativeSessionDetails for Details {
    fn fits_engine(&self, _: &culprit_model::EngineId) -> bool {
        true
    }
    fn is_valid_in<Host>(&self, _: &ActivitySessionContext<Host>, _: &ActivityKey, _: bool) -> bool {
        true
    }
    fn open_transaction(&self) -> Option<&str> {
        None
    }
    fn history_name(&self) -> Option<NativeIdentity> {
        Some(NativeIdentity::new(self.0))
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
        None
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

pub(super) const FIRST: &str = "2027-01-10T08:00:00Z";
pub(super) const LATER: &str = "2027-01-10T08:01:00Z";

fn key(session: &str) -> ActivityKey {
    let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "g1".into() };
    ActivityKey { session: named(session), request: Some(named("0")), transaction: None }
}

fn receipt(name: &str) -> DiagnosticEvidenceRef {
    let observation_id = format!("reading-{name}");
    let receipt = DiagnosticEvidenceRef {
        origin: Default::default(),
        batch_id: batch_id(&observation_id, TelemetryStream::ActivityObservations).unwrap(),
        capture: CaptureIdentity {
            observation_id,
            revision: Some(CaptureRevision { outbox_id: "box".into(), owner_epoch: "1".into(), sequence: "1".into() }),
        },
        manifest_sha256: digest(b"manifest").into(),
        source_scope_id: digest(b"scope"),
        stream: TelemetryStream::ActivityObservations,
        native_key: NativeRecordIdentity::Activity(key(name)),
        record_id: digest(name.as_bytes()).into(),
        payload_sha256: digest(b"payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
    };
    assert!(receipt.is_valid());
    receipt
}

/// A row that is about no session.
fn sample() -> DiagnosticEvidenceRef {
    let mut row = receipt("61");
    row.stream = TelemetryStream::OperationalSamples;
    row.batch_id = batch_id(&row.capture.observation_id, row.stream).unwrap();
    row.native_key = NativeRecordIdentity::Operational { source: "grants".into(), key: digest(b"grant") };
    assert!(row.is_valid());
    row
}

fn page() -> ObservedWaitResource {
    let kind = culprit_model::wait_resources::WaitResourceKind::MemoryPage;
    ObservedWaitResource { kind, native: NativeIdentity::new("2:1:128") }
}

fn sql(text: &str) -> DefinitionPayload {
    DefinitionPayload::from_redacted_text(text.into())
}

fn row(session: &str) -> Row {
    Row {
        session_context: None,
        blocking_status: crate::ActivityBlockingStatus::Known,
        waiting_on_lock: None,
        key: key(session),
        idle: false,
        scope: ActivityScopeBasis::RequestDatabase,
        state: "running".into(),
        database: Some("shop".into()),
        command: Some("UPDATE".into()),
        last_request_age_ms: None,
        open_transactions: Some(1),
        elapsed_ms: None,
        transaction_age_ms: None,
        session_counters: Default::default(),
        request_counters: None,
        wait: None,
        query_hash: Some("0x01".into()),
        statement_identity: Some(NativeIdentity::new(format!("handle-{session}"))),
        client: None,
        statement: sql("UPDATE orders SET state = ?"),
        code: None,
        previous: None,
        statement_maintenance: None,
    }
}

pub(super) fn seen(session: &str, role: Role, at: &str, waited: Option<bool>) -> DerivedParticipant {
    DerivedParticipant::from_activity(&row(session), [role], at, waited, receipt(session))
}

pub(crate) fn head(session: &str) -> DerivedParticipant {
    seen(session, Role::HeadBlocker, FIRST, Some(false))
}

fn affected(session: &str) -> DerivedParticipant {
    seen(session, Role::Affected, FIRST, Some(true))
}

fn edge(waiter: &str, blocker: &str, elapsed_ms: u64) -> DerivedWaitEdge {
    DerivedWaitEdge {
        waiter: waiter.into(),
        blocker: DerivedWaitBlocker::Participant { id: blocker.into() },
        observed_at: FIRST.into(),
        wait_type: Some("LOCK".into()),
        mode: None,
        held_mode: None,
        resource: None,
        object: None,
        index: None,
        object_kind: None,
        being_changed: None,
        elapsed_ms: Some(Counter::new(elapsed_ms)),
        basis: DerivedWaitBasis::EngineReported,
        evidence: vec![receipt(waiter)],
    }
}

pub(crate) fn case(entries: impl IntoIterator<Item = DerivedParticipant>) -> DerivedParticipants {
    let mut case = DerivedParticipants::default();
    for entry in entries {
        case.add(entry).unwrap();
    }
    case
}

fn query(id: &str) -> NativeQueryIdentity {
    NativeQueryIdentity { query_id: id.into(), qualifiers: Default::default() }
}

fn native(id: &str) -> DerivedStatementIdentity {
    DerivedStatementIdentity::Native(NativeIdentity::new(id))
}

fn responsible(identity: DerivedStatementIdentity, proof: DerivedStatementProof) -> DerivedParticipantStatement {
    let statement = DerivedStatement::new(sql("INSERT INTO totals SELECT ?"));
    DerivedParticipantStatement::Responsible {
        statement: ResponsibleStatement::new(identity, statement, at_first(), proof, vec![receipt("proof")]).unwrap(),
    }
}

fn at_first() -> Vec<DerivedRelation> {
    vec![DerivedRelation::at(DerivedWhen::look(FIRST))]
}

fn because(why: DerivedStatementSupport) -> DerivedReason {
    DerivedReason { why, relations: at_first() }
}

fn supported(id: &str) -> DerivedParticipantStatement {
    DerivedParticipantStatement::Supported {
        statement: DerivedStatement { identity: Some(native(id)), ..DerivedStatement::new(sql("UPDATE a SET b = ?")) },
        support: vec![because(DerivedStatementSupport::WritesBlockedObject)],
    }
}

fn with(mut entry: DerivedParticipant, statement: DerivedParticipantStatement) -> DerivedParticipant {
    entry.statements.push(statement);
    entry
}

fn history(statement: &mut DerivedParticipantStatement, found: DerivedHistoryMatch) {
    match statement {
        DerivedParticipantStatement::Supported { statement, .. } => statement.history = Some(found),
        other => panic!("{other:?}"),
    }
}

fn exact(id: &str, plan: &str, link: DerivedPlanLink) -> DerivedHistoryMatch {
    DerivedHistoryMatch::Exact {
        query: query(id),
        plans: vec![DerivedHistoryPlan {
            identity: NativePlanIdentity { plan_id: plan.into(), query: query(id), qualifiers: Default::default() },
            plan_hash: None,
            link,
        }],
        evidence: vec![receipt(plan)],
    }
}

pub(super) fn read_back(case: &DerivedParticipants) -> DerivedParticipants {
    serde_json::from_value(serde_json::to_value(case).unwrap()).unwrap()
}

#[test]
fn a_known_head_shows_what_it_runs_now_as_context() {
    let case = case([head("61")]);
    assert!(matches!(case.entries[0].statements[..], [DerivedParticipantStatement::Current { .. }]));
    assert!(case.is_valid());
    assert_eq!(read_back(&case), case);
}

#[test]
fn an_idle_head_shows_its_last_statement_as_context() {
    let idle = |open_transactions| Row { idle: true, open_transactions, ..row("61") };
    let of = |row: &Row| DerivedParticipant::from_activity(row, [Role::HeadBlocker], FIRST, Some(false), receipt("61"));
    let open = of(&idle(Some(1)));
    assert!(matches!(open.statements[..], [DerivedParticipantStatement::Previous { .. }]));
    assert_eq!(open.sightings[0].state, Some(DerivedSessionState::IdleInTransaction));
    assert_eq!(of(&idle(Some(0))).sightings[0].state, Some(DerivedSessionState::Idle));
    let unknown = of(&idle(None));
    assert_eq!(unknown.sightings[0].state, Some(DerivedSessionState::Idle));
    assert_eq!(unknown.sightings[0].transaction, None);
}

/// The query history is read later, when the reading itself can be gone.
#[test]
fn a_statement_keeps_what_the_query_history_calls_it() {
    let session = ActivitySessionContext {
        lifecycle: SessionLifecycle::Running,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(Details("stored-7"))),
    };
    let name = |row: &Row| {
        let seen = DerivedParticipant::from_activity(row, [Role::Affected], FIRST, Some(true), receipt("61"));
        seen.statements[0].statement().history_name.clone()
    };
    assert_eq!(
        name(&Row { session_context: Some(Box::new(session)), ..row("61") }),
        Some(NativeIdentity::new("stored-7"))
    );
    assert_eq!(name(&row("61")), None);
}

#[test]
fn a_reading_says_how_long_a_session_has_been_idle_and_logged_in() {
    let session = ActivitySessionContext {
        lifecycle: SessionLifecycle::Idle,
        login_age_ms: Some(Counter::new(9_000)),
        last_request_end_age_ms: Some(Counter::new(700)),
        client_library: None,
        client_process_id: None,
        native: None,
    };
    let times = |row: &Row| {
        let seen = DerivedParticipant::from_activity(row, [Role::HeadBlocker], FIRST, Some(false), receipt("61"));
        let seen = &seen.sightings[0];
        [seen.last_request_started_ms, seen.last_request_ended_ms, seen.logged_in_ms]
    };
    let started = Some(Counter::new(800));
    let session_context = Some(Box::new(session));
    let known = Row { idle: true, last_request_age_ms: started, session_context, ..row("61") };
    assert_eq!(times(&known), [started, Some(Counter::new(700)), Some(Counter::new(9_000))]);
    assert_eq!(times(&row("61")), [None; 3]);
}

#[test]
fn an_affected_session_suffered_its_statement() {
    let waiting = Row {
        wait: Some(ActivityWait {
            class: None,
            identified_resources: vec![],
            native_type: Some("LOCK".into()),
            elapsed_ms: Some(Counter::new(40)),
            owners: vec![],
            resources: None,
        }),
        ..row("75")
    };
    let entry = DerivedParticipant::from_activity(&waiting, [Role::Affected], FIRST, Some(true), receipt("75"));
    assert!(matches!(entry.statements[..], [DerivedParticipantStatement::Suffered { .. }]));
    assert_eq!(entry.sightings[0].state, Some(DerivedSessionState::Waiting));
    // Nobody is known to hold what it waits for, so only the sighting can say what it is.
    let wait = entry.sightings[0].wait.clone().unwrap();
    assert_eq!((wait.wait_type.as_deref(), wait.elapsed_ms), (Some("LOCK"), Some(Counter::new(40))));
    assert_eq!(affected("75").sightings[0].state, Some(DerivedSessionState::Running));
    assert_eq!(affected("75").sightings[0].wait, None);
}

#[test]
fn each_participant_gets_an_id_of_its_own() {
    let request = |id: &str| {
        let mut entry = head("61");
        let of = Some(NativeActivityIdentity { id: id.into(), generation: "g1".into() });
        let key = ActivityKey { request: of, ..key("61") };
        entry.sightings[0].evidence.native_key = NativeRecordIdentity::Activity(key.clone());
        entry.actor = Some(DerivedActor::Activity(key));
        entry
    };
    let mut recorded = DerivedParticipant::new(None, DerivedWhen::look(FIRST), [Role::Contributor]);
    recorded
        .statements
        .push(responsible(DerivedStatementIdentity::QueryHistory(query("41")), DerivedStatementProof::MeasuredWork));
    let case = case([request("0"), request("1"), request("1"), recorded]);
    assert_eq!(case.entries.iter().map(DerivedParticipant::id).collect::<Vec<_>>(), ["61", "61/1", "61#2", "41"]);
    assert!(case.is_valid());
    let mut twice = case.clone();
    twice.entries.push(case.entries[0].clone());
    assert!(!twice.is_valid());
}

#[test]
fn a_participant_needs_a_role_and_a_receipt_and_cannot_be_both_ends_of_a_guess() {
    let add = |entry: DerivedParticipant| DerivedParticipants::default().add(entry);
    let actor = || Some(DerivedActor::Activity(key("61")));
    let named = |roles: &[Role]| DerivedParticipant::new(actor(), DerivedWhen::look(FIRST), roles.iter().copied());
    assert!(add(named(&[Role::Holder])).is_err());
    let cited = |roles: &[Role]| DerivedParticipant { evidence: vec![receipt("75")], ..named(roles) };
    assert!(add(cited(&[])).is_err());
    assert!(add(cited(&[Role::Holder])).is_ok());
    assert!(add(cited(&[Role::HeadBlocker])).is_ok());
    assert!(add(cited(&[Role::LastKnownBlocker])).is_ok());
    assert!(add(cited(&[Role::HeadBlocker, Role::LastKnownBlocker])).is_err());
    // It can be one of them now and the other one a minute later.
    let and_at = |when: DerivedWhen| {
        let mut entry = cited(&[Role::HeadBlocker]);
        entry.roles.push(DerivedRolesAt { when, roles: [Role::LastKnownBlocker].into() });
        add(entry)
    };
    assert!(and_at(DerivedWhen::look(LATER)).is_ok());
    assert!(and_at(DerivedWhen::look(FIRST)).is_err(), "a time stands there once");
    assert!(and_at(DerivedWhen::look("yesterday")).is_err());
    assert!(add(DerivedParticipant { roles: vec![], ..cited(&[Role::Holder]) }).is_err());
}

#[test]
fn a_measured_time_has_a_beginning_before_its_end() {
    let measured = |from: &str, until: &str| DerivedWhen::measured(from, until);
    let hour = measured(FIRST, LATER).unwrap();
    assert!(measured(LATER, FIRST).is_none() && measured("yesterday", LATER).is_none());
    assert_eq!((hour.until(), DerivedWhen::Unknown.until()), (Some(LATER), None));
    assert_eq!(DerivedWhen::look(FIRST).until(), Some(FIRST));
    assert!(hour.is_same(&hour.clone()) && !hour.is_same(&DerivedWhen::look(LATER)));
    assert!(!DerivedWhen::Unknown.is_same(&DerivedWhen::Unknown), "nobody knows whether it is the same one");
    assert!(DerivedWhen::look(FIRST).is_look_at(FIRST) && !DerivedWhen::look(FIRST).is_look_at(LATER));
    assert!(!hour.is_look_at(LATER));
}

/// Otherwise a saved case could put what one session did on another one.
#[test]
fn a_row_of_another_session_or_request_shows_nobody_else() {
    let shown_by = |receipt: DiagnosticEvidenceRef, actor: Option<DerivedActor>| {
        let mut entry = head("61");
        entry.sightings[0].evidence = receipt;
        entry.actor = actor;
        DerivedParticipants::default().add(entry).is_ok()
    };
    let own = || Some(DerivedActor::Activity(key("61")));
    assert!(shown_by(receipt("61"), own()));
    assert!(!shown_by(receipt("75"), own()));
    assert!(!shown_by(receipt("61"), None));
    let row_of = |request: Option<&str>| {
        let mut row = receipt("61");
        let request = request.map(|id| NativeActivityIdentity { id: id.into(), generation: "g1".into() });
        row.native_key = NativeRecordIdentity::Activity(ActivityKey { request, ..key("61") });
        row
    };
    assert!(shown_by(row_of(Some("0")), own()));
    assert!(!shown_by(row_of(Some("1")), own()));
    assert!(shown_by(row_of(None), own()), "a row of the session alone contradicts none of its requests");
    // A row of another kind names no session, so there is nothing to compare.
    assert!(shown_by(sample(), own()));
}

#[test]
fn a_session_number_without_its_generation_identifies_nobody() {
    let owner = |generation: Option<&str>| {
        DerivedActor::WaitOwner(ActivityWaitOwner::Session { id: "61".into(), generation: generation.map(Into::into) })
    };
    assert!(owner(Some("g1")).is_identified() && !owner(None).is_identified());
    assert!(DerivedActor::Activity(key("61")).is_identified());
}

#[test]
fn a_session_number_is_enough_where_one_look_is_all_there_is() {
    let engine = culprit_model::EngineId::from_static("made-up");
    let look = |taken_at: &str| Look::live_view(&engine, taken_at).unwrap();
    let row = |look: &Look, session: &str, place| {
        look.row(NativeRecordIdentity::Operational { source: "sessions".into(), key: session.into() }, place).unwrap()
    };
    let numbered = |evidence: DiagnosticEvidenceRef| {
        let mut entry = head("61");
        entry.actor = Some(DerivedActor::WaitOwner(ActivityWaitOwner::Session { id: "61".into(), generation: None }));
        entry.sightings[0].evidence = evidence;
        entry
    };
    let (now, later) = (look(FIRST), look(LATER));
    let mut seen = numbered(row(&now, "61", 0));
    assert!(seen.is_identified());
    seen.evidence.push(row(&now, "75", 1));
    assert!(seen.is_identified(), "the one that waits for it was read in the same look");
    seen.evidence.push(row(&later, "75", 1));
    assert!(!seen.is_identified(), "at another look the number can belong to somebody else");
    // The collector looks again and again, and this session was named only by the others.
    assert!(!numbered(receipt("61")).is_identified());
    let unseen = DerivedParticipant { sightings: vec![], evidence: vec![row(&now, "75", 1)], ..numbered(sample()) };
    assert!(!unseen.is_identified());
}

#[test]
fn only_a_blocker_that_no_reading_shows_has_a_reason_why() {
    let session = ActivityWaitOwner::Session { id: "61".into(), generation: None };
    let transaction = |owner| ActivityWaitOwner::Transaction { native_id: "7001".into(), owner };
    let unseen = |actor, role| {
        let mut entry = DerivedParticipant::new(Some(actor), DerivedWhen::look(FIRST), [role]);
        entry.unseen = Some(DerivedUnseen::OnNode { node: "node-2".into() });
        entry.evidence = vec![receipt("75")];
        DerivedParticipants::default().add(entry).is_ok()
    };
    for owner in [session, transaction(TransactionWaitOwner::Active)] {
        assert!(unseen(DerivedActor::WaitOwner(owner.clone()), Role::LastKnownBlocker), "{owner:?}");
        assert!(!unseen(DerivedActor::WaitOwner(owner), Role::HeadBlocker), "nobody saw that the chain ended with it");
    }
    for owner in [TransactionWaitOwner::Prepared, TransactionWaitOwner::Orphaned, TransactionWaitOwner::Recovery] {
        let owner = DerivedActor::WaitOwner(transaction(owner));
        assert!(unseen(owner, Role::HeadBlocker), "nothing runs in it, so it waits for nobody");
    }
    assert!(!unseen(DerivedActor::Activity(key("61")), Role::LastKnownBlocker), "it has a row of its own");
    let mut seen = seen("61", Role::LastKnownBlocker, FIRST, None);
    seen.unseen = Some(DerivedUnseen::NotListed);
    assert!(DerivedParticipants::default().add(seen).is_err());
}

#[test]
fn a_candidate_needs_a_reason_and_running_is_none() {
    assert!(DerivedParticipants::default().add(with(head("61"), supported("s"))).is_ok());
    let with_support = |support| DerivedParticipantStatement::Supported {
        statement: DerivedStatement::new(sql("UPDATE a SET b = ?")),
        support,
    };
    let add = |support: Vec<DerivedStatementSupport>| {
        let support = support.into_iter().map(because).collect();
        DerivedParticipants::default().add(with(head("61"), with_support(support)))
    };
    assert!(add(vec![]).is_err());
    let of_no_time = DerivedReason { relations: vec![], ..because(DerivedStatementSupport::OwnPlan) };
    assert!(DerivedParticipants::default().add(with(head("61"), with_support(vec![of_no_time]))).is_err());
    let on_object = |observed_at: &str, evidence| {
        vec![DerivedStatementSupport::SeenOnObject { observed_at: observed_at.into(), evidence }]
    };
    assert!(add(on_object(FIRST, vec![])).is_err());
    assert!(add(on_object("yesterday", vec![receipt("61")])).is_err());
    assert!(add(on_object(FIRST, vec![receipt("61")])).is_ok());
    let used = |own, listed| {
        vec![DerivedStatementSupport::UsedStorage { used: StorageUse { work: StorageWork::PagesRead, own, listed } }]
    };
    assert!(add(used(3.0, 3.0)).is_ok() && add(used(4.0, 3.0)).is_err());
    let changed = |rows, of_all| {
        let [rows, of_all] = [rows, of_all].map(Counter::new);
        vec![DerivedStatementSupport::ChangedMostRows { rows, of_all }]
    };
    for (rows, of_all, is_most) in [(6, 11, true), (6, 12, false), (11, 11, true), (12, 11, false), (0, 0, false)] {
        assert_eq!(add(changed(rows, of_all)).is_ok(), is_most, "{rows} of {of_all}");
    }
}

#[test]
fn a_proof_without_a_statement_identity_or_a_receipt_cannot_be_made_or_read() {
    let statement = || DerivedStatement::new(sql("DELETE FROM a"));
    let proof = DerivedStatementProof::RunningTask;
    let prove = |identity, relations, evidence| {
        ResponsibleStatement::new(identity, statement(), relations, proof.clone(), evidence)
    };
    let good = prove(native("s"), at_first(), vec![receipt("61")]).unwrap();
    assert!(prove(native("s"), at_first(), vec![]).is_err());
    assert!(prove(native("s"), vec![], vec![receipt("61")]).is_err(), "it would count for every moment");
    let unknown = vec![DerivedRelation::at(DerivedWhen::Unknown)];
    assert!(prove(native("s"), unknown, vec![receipt("61")]).is_err(), "and this one for none");
    // Only a statement that ran has a task, a request or a transaction.
    let recorded = || DerivedStatementIdentity::QueryHistory(query("41"));
    assert!(prove(recorded(), at_first(), vec![receipt("61")]).is_err());
    // A log names the statements that worked or asked for something by its own numbers.
    for (proof, kind) in [
        (DerivedStatementProof::MeasuredWork, StatementEvidence::MeasuredWork),
        (DerivedStatementProof::AskedForIt, StatementEvidence::AskedForIt),
    ] {
        assert_eq!((proof.kind(), proof.shown_for()), (kind, ShownFor::ThatTime));
        ResponsibleStatement::new(recorded(), statement(), at_first(), proof, vec![receipt("61")]).unwrap();
    }
    let stored = serde_json::to_value(&good).unwrap();
    assert_eq!(serde_json::from_value::<ResponsibleStatement>(stored.clone()).unwrap(), good);
    // Who has a lock is an answer of the server, and no row has it. So the read with the answer is named.
    let about_a_lock = |basis, relations| {
        let proof = DerivedStatementProof::StatementTransaction { basis };
        ResponsibleStatement::new(native("s"), statement(), relations, proof, vec![receipt("61")])
    };
    let asked = |relations| about_a_lock(DerivedLockBasis::ServerListed, relations);
    let answered = |at| DerivedRelation::at(DerivedWhen::look(at)).said_in(&receipt("61").capture_ref());
    assert!(asked(at_first()).is_err() && asked(vec![answered(FIRST)]).is_ok());
    assert!(asked(vec![answered(LATER), at_first().remove(0)]).is_err(), "one of the times has no read");
    let concluded = about_a_lock(DerivedLockBasis::ConcludedFromTransaction, at_first());
    assert!(concluded.is_ok(), "the row of the session says when its transaction began");
    for path in ["/statement/identity", "/evidence", "/relations"] {
        let mut broken = stored.clone();
        let empty = if path == "/statement/identity" { serde_json::Value::Null } else { serde_json::json!([]) };
        *broken.pointer_mut(path).unwrap() = empty;
        assert!(serde_json::from_value::<ResponsibleStatement>(broken).is_err(), "{path}");
    }
    let mut claimed = stored;
    claimed["proof"] = serde_json::json!({"kind": "it-ran-at-that-time"});
    assert!(serde_json::from_value::<ResponsibleStatement>(claimed).is_err());
}

#[test]
fn something_else_than_a_statement_can_be_responsible_with_its_own_proof() {
    let part = |kind, proof| ResponsiblePart::new(kind, "nightly", proof, vec![receipt("part")]);
    assert!(part(DerivedPartKind::Setting, DerivedPartProof::ReachedLimit).is_ok());
    for kind in [DerivedPartKind::Job, DerivedPartKind::SchemaChange, DerivedPartKind::Maintenance] {
        assert!(part(kind, DerivedPartProof::ReachedLimit).is_err(), "{kind:?}");
        assert!(part(kind, DerivedPartProof::EngineReported).is_ok(), "{kind:?}");
    }
    assert!(
        ResponsiblePart::new(DerivedPartKind::Job, "", DerivedPartProof::EngineReported, vec![receipt("a")]).is_err()
    );
    assert!(ResponsiblePart::new(DerivedPartKind::Job, "a", DerivedPartProof::EngineReported, vec![]).is_err());
    let listed = |at: &str| part(DerivedPartKind::Application, DerivedPartProof::Listed { at: at.into() });
    assert!(listed(FIRST).is_ok() && listed("noon").is_err());

    let job = |participant: &str| {
        let when = vec![DerivedWhen::look(FIRST)];
        let proof = DerivedPartProof::RanAsParticipant { participant: participant.into(), when };
        part(DerivedPartKind::Job, proof).unwrap()
    };
    let mut blocked = case([head("61"), affected("75")]);
    assert!(blocked.blame(job("99")).is_err());
    blocked.blame(job("61")).unwrap();
    assert_eq!(blocked.parts[0].worker(), Some("61"));
    assert!(blocked.is_valid());
    assert_eq!(read_back(&blocked), blocked);
    blocked.entries.remove(0);
    assert!(!blocked.is_valid());
}

#[test]
fn what_a_list_names_stands_on_the_row_of_the_list_and_not_on_the_one_that_opened_the_case() {
    let named =
        |shown_by, name| NamedPart { kind: DerivedPartKind::Application, shown_by, name }.shown_in(receipt("counter"));
    let shop = || PartName::new("shop");
    let listed = || shop().listed(FIRST, receipt("client"));
    let part = named(PartEvidence::Listed, listed()).unwrap();
    assert_eq!(part.proof(), &DerivedPartProof::Listed { at: FIRST.into() });
    assert_eq!(part.evidence(), [receipt("client")]);
    let likely = named(PartEvidence::Likely, shop()).unwrap();
    assert_eq!((likely.proof(), likely.evidence()), (&DerivedPartProof::Likely, &[receipt("counter")][..]));
    assert_eq!(named(PartEvidence::EngineReported, shop()).unwrap().evidence(), [receipt("counter")]);
    assert!(named(PartEvidence::Listed, shop()).is_err(), "no row shows it");
    assert!(named(PartEvidence::EngineReported, listed()).is_err(), "two rows would show it");
}

#[test]
fn an_edge_needs_two_participants_or_an_owner_that_the_server_does_not_know() {
    let mut case = case([head("61"), affected("75")]);
    for (waiter, blocker) in [("75", "99"), ("99", "61"), ("75", "75")] {
        assert!(case.connect(edge(waiter, blocker, 5)).is_err(), "{waiter} {blocker}");
    }
    case.connect(edge("75", "61", 5)).unwrap();
    let unknown = DerivedWaitBlocker::Unknown { native_id: "-5".into(), reason: UnknownWaitOwner::UntrackedLatch };
    case.connect(DerivedWaitEdge { blocker: unknown, ..edge("75", "61", 5) }).unwrap();
    assert_eq!(case.edges.iter().map(DerivedWaitEdge::blocker_id).collect::<Vec<_>>(), [Some("61"), None]);
    assert!(case.is_valid());
    case.entries.remove(0);
    assert!(!case.is_valid());
}

#[test]
fn a_wait_has_a_row_of_its_own_or_the_one_that_shows_its_waiter_at_that_moment() {
    let mut case = case([head("61"), affected("75")]);
    let without_row = |observed_at: &str| DerivedWaitEdge {
        evidence: vec![],
        observed_at: observed_at.into(),
        ..edge("75", "61", 5)
    };
    assert!(case.connect(without_row(LATER)).is_err(), "nobody saw it then");
    case.connect(without_row(FIRST)).unwrap();
    assert_eq!(case.waiter_rows(&case.edges[0]).collect::<Vec<_>>(), [&case.entries[1].sightings[0].evidence]);
    assert!(case.is_valid());
    case.edges[0].observed_at = LATER.into();
    assert!(!case.is_valid());
}

#[test]
fn a_shared_wait_counts_everyone_even_without_a_participant() {
    let count = |wait_type: &str, waiters| DerivedWaitCount { wait_type: wait_type.into(), waiters };
    let wait = |by_type| DerivedSharedWait {
        observed_at: FIRST.into(),
        waited_for: Contended::Resource(page()),
        object: None,
        object_seen_at: None,
        object_kind: None,
        being_changed: None,
        by_type,
        longest_ms: None,
        evidence: vec![receipt("75")],
    };
    let mut case = DerivedParticipants::default();
    assert!(case.share(wait(vec![])).is_err());
    assert!(case.share(wait(vec![count("shared", 0)])).is_err());
    let burst = wait(vec![count("shared", 11), count("exclusive", 7)]);
    case.share(burst).unwrap();
    assert!(!case.is_empty());
    assert!(case.is_valid());
}

#[test]
fn a_match_needs_what_it_claims() {
    let add = |found| {
        let mut statement = supported("s");
        history(&mut statement, found);
        DerivedParticipants::default().add(with(head("61"), statement))
    };
    let evidence = || vec![receipt("a")];
    assert!(add(DerivedHistoryMatch::NoMatch { captures: vec![] }).is_err());
    assert!(add(DerivedHistoryMatch::NoMatch { captures: vec![receipt("a").capture_ref()] }).is_ok());
    assert!(
        add(DerivedHistoryMatch::Ambiguous { queries: vec![query("41")], omitted_queries: 0, evidence: evidence() })
            .is_err()
    );
    assert!(
        add(DerivedHistoryMatch::Ambiguous {
            queries: vec![query("41"), query("42")],
            omitted_queries: 0,
            evidence: evidence()
        })
        .is_ok()
    );
    assert!(add(DerivedHistoryMatch::Family { queries: vec![], omitted_queries: 0, evidence: evidence() }).is_err());
    assert!(
        add(DerivedHistoryMatch::Family { queries: vec![query("41")], omitted_queries: 0, evidence: vec![] }).is_err()
    );
    assert!(add(exact("41", "7", DerivedPlanLink::Running)).is_ok());
    let DerivedHistoryMatch::Exact { plans, evidence, .. } = exact("41", "7", DerivedPlanLink::Running) else {
        unreachable!()
    };
    assert!(add(DerivedHistoryMatch::Exact { query: query("42"), plans, evidence }).is_err());
}

/// The log has the text next to the numbers, and calls the statement by an ID of its own.
#[test]
fn a_recorded_statement_is_the_one_that_its_record_measured() {
    let id = |hash: &str| StatementId::HashOnly { hash: hash.into(), schema: None };
    let is_valid = |identity: StatementId, evidence: DiagnosticEvidenceRef| {
        let interval = TelemetryInterval { native_id: "71".into(), from: FIRST.into(), until: LATER.into() };
        let period = RecordedPeriod { intervals: 1, interval, work: RecordedWork::nothing() };
        let member = FamilyMember {
            query: query("41"),
            object: None,
            object_lookup: None,
            plans: vec![],
            periods: vec![period],
        };
        let family = StatementFamily {
            id: id("0A"),
            basis: FamilyBasis::QueryHashOnly,
            text_digest: None,
            differs_in: Default::default(),
            also_in_callers: false,
            members: vec![member],
            omitted: None,
        };
        let found =
            DerivedHistoryMatch::Recorded { family: Box::new(family), evidence: vec![evidence], has_its_text: true };
        let mut statement = supported("61");
        history(&mut statement, found);
        let DerivedParticipantStatement::Supported { statement: named, .. } = &mut statement else { unreachable!() };
        named.identity = Some(DerivedStatementIdentity::Recorded(identity));
        DerivedParticipants::default().add(with(head("61"), statement)).is_ok()
    };
    assert!(is_valid(id("0A"), sample()));
    assert!(!is_valid(id("0B"), sample()), "the record is about another statement");
    assert!(!is_valid(id("0A"), receipt("61")), "a session measures nothing");
}

fn code(content: CodeContent) -> RequestCode {
    RequestCode { identity: CodeIdentity::new(NativeIdentity::new("batch-61")), content, phase: CodePhase::Unknown }
}

fn in_code(content: CodeContent) -> DerivedParticipants {
    let row = Row {
        code: Some(code(content)),
        statement_identity: None,
        query_hash: None,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        ..row("61")
    };
    case([DerivedParticipant::from_activity(&row, [Role::HeadBlocker], FIRST, Some(false), receipt("61"))])
}

#[test]
fn a_batch_without_a_current_statement_is_shown_as_a_batch() {
    let seen = in_code(CodeContent::Batch { text: sql("BEGIN; UPDATE orders SET state = ?") });
    let [DerivedParticipantStatement::Current { statement }] = &seen.entries[0].statements[..] else {
        panic!("{:?}", seen.entries[0].statements)
    };
    assert!(statement.identity.is_none() && !statement.sql.is_available());
    assert_eq!(statement.code.as_ref().and_then(RequestCode::batch), Some(&sql("BEGIN; UPDATE orders SET state = ?")));
    assert!(seen.is_valid());
    // An idle session keeps its last batch even if it has no request any more.
    let mut idle = row("61");
    idle.idle = true;
    idle.key.request = None;
    idle.query_hash = None;
    idle.statement_identity = None;
    idle.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let last = |row: &Row| {
        DerivedParticipant::from_activity(row, [Role::HeadBlocker], FIRST, Some(false), receipt("61")).statements
    };
    assert!(last(&idle).is_empty());
    idle.code = Some(code(CodeContent::Unknown));
    assert!(matches!(last(&idle)[..], [DerivedParticipantStatement::Previous { .. }]));
}

#[test]
fn what_an_idle_session_ran_last_is_in_the_answer_as_that_and_with_its_kind() {
    let missing = || DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    let mut idle = Row { idle: true, query_hash: None, statement_identity: None, statement: missing(), ..row("61") };
    idle.key.request = None;
    let batch = || code(CodeContent::Batch { text: sql("BEGIN; UPDATE orders SET state = ?") });
    for (previous, text, in_code) in [
        (
            PreviousRequest::Statement { text: sql("UPDATE orders SET state = ?") },
            sql("UPDATE orders SET state = ?"),
            None,
        ),
        (PreviousRequest::Statement { text: missing() }, missing(), None),
        (PreviousRequest::Code { code: batch() }, missing(), Some(batch())),
    ] {
        idle.previous = Some(previous);
        for role in [Role::HeadBlocker, Role::Affected] {
            let seen = DerivedParticipant::from_activity(&idle, [role], FIRST, Some(false), receipt("61"));
            let [DerivedParticipantStatement::Previous { statement }] = &seen.statements[..] else {
                panic!("{:?}", seen.statements)
            };
            assert_eq!((&statement.sql, &statement.code), (&text, &in_code));
        }
    }
}

#[test]
fn a_case_has_a_fixed_size() {
    let crowd = |participants: usize| case((0..participants).map(|at| affected(&format!("w{at}"))));
    assert!(crowd(MAX_PARTICIPANTS).is_valid() && !crowd(MAX_PARTICIPANTS + 1).is_valid());
    let waits = |edges: usize| {
        let mut case = case([head("61"), affected("75")]);
        case.edges = vec![edge("75", "61", 5); edges];
        case
    };
    assert!(waits(MAX_WAIT_EDGES).is_valid() && !waits(MAX_WAIT_EDGES + 1).is_valid());
    let shared = |waits: usize| {
        let wait = DerivedSharedWait {
            observed_at: FIRST.into(),
            waited_for: Contended::Resource(page()),
            object: None,
            object_seen_at: None,
            object_kind: None,
            being_changed: None,
            by_type: vec![DerivedWaitCount { wait_type: "shared".into(), waiters: 2 }],
            longest_ms: None,
            evidence: vec![receipt("75")],
        };
        DerivedParticipants { shared_waits: vec![wait; waits], ..Default::default() }
    };
    assert!(shared(MAX_SHARED_WAITS).is_valid() && !shared(MAX_SHARED_WAITS + 1).is_valid());

    // All texts together share what one case has.
    let texts = |sessions: usize| {
        let long = |at: usize| {
            let mut entry = affected(&at.to_string());
            entry.statements =
                in_code(CodeContent::Batch { text: sql(&"x".repeat(60_000)) }).entries.remove(0).statements;
            entry
        };
        case((0..sessions).map(long))
    };
    assert!(texts(2).is_valid() && !texts(3).is_valid());
}

#[test]
fn a_stored_case_has_no_text_over_64_kb() {
    assert_eq!(crate::derived_diagnosis::MAX_DERIVED_SQL_BYTES, 65_536);
    let ran = |text: DefinitionPayload| {
        let row = Row { statement: text, ..row("61") };
        DerivedParticipant::from_activity(&row, [Role::Affected], FIRST, Some(true), receipt("61"))
    };
    let proven = |text: DefinitionPayload| {
        let (proof, evidence) = (DerivedStatementProof::RunningTask, vec![receipt("61")]);
        let statement = DerivedStatement::new(text);
        let statement = ResponsibleStatement::new(native("s"), statement, at_first(), proof, evidence).unwrap();
        DerivedParticipant { statements: vec![DerivedParticipantStatement::Responsible { statement }], ..head("61") }
    };
    let possible = |text: DefinitionPayload| {
        let mut possible = narrowing(1);
        possible.statements[0].sql = text;
        DerivedParticipant { narrowed: vec![possible], ..head("61") }
    };
    // Bytes count, not characters.
    for (text, is_stored) in [
        ("a".repeat(65_536), true),
        ("a".repeat(65_537), false),
        ("é".repeat(32_768), true),
        ("é".repeat(32_769), false),
        ("表".repeat(21_846), false),
    ] {
        let text = sql(&text);
        assert_eq!(has_room_for_text(&text), is_stored);
        for entry in [ran(text.clone()), proven(text.clone()), possible(text.clone())] {
            assert_eq!(case([entry]).is_valid(), is_stored);
        }
        assert_eq!(in_code(CodeContent::Batch { text }).is_valid(), is_stored);
    }
    let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Encrypted };
    assert!(has_room_for_text(&missing) && case([ran(missing)]).is_valid());
}

fn narrowing(statements: usize) -> DerivedNarrowing {
    let statement = |at: usize| DerivedStatement {
        identity: Some(native(&at.to_string())),
        ..DerivedStatement::new(sql("UPDATE a SET b = ?"))
    };
    DerivedNarrowing {
        object: "orders".into(),
        statements: (0..statements).map(statement).collect(),
        checked: 17,
        shown_by: None,
        relations: at_first(),
        evidence: vec![receipt("61")],
    }
}

#[test]
fn a_narrowing_has_one_to_sixteen_statements_an_object_and_a_receipt() {
    let add = |narrowing| {
        let entry = DerivedParticipant { narrowed: vec![narrowing], ..head("61") };
        DerivedParticipants::default().add(entry)
    };
    for (statements, fits) in [(0, false), (1, true), (16, true), (17, false)] {
        assert_eq!(add(narrowing(statements)).is_ok(), fits, "{statements}");
    }
    assert!(add(DerivedNarrowing { object: String::new(), ..narrowing(2) }).is_err());
    assert!(add(DerivedNarrowing { evidence: vec![], ..narrowing(2) }).is_err());
    assert!(add(DerivedNarrowing { relations: vec![], ..narrowing(2) }).is_err());
    assert!(add(DerivedNarrowing { checked: 1, ..narrowing(2) }).is_err());
    assert!(add(DerivedNarrowing { checked: 2, ..narrowing(2) }).is_ok());
    let mut unnamed = narrowing(2);
    unnamed.statements[1].query_hash = Some(String::new());
    assert!(add(unnamed).is_err());
}

#[test]
fn what_a_narrowing_cites_and_searched_counts_like_that_of_any_other_statement() {
    let mut grouped = narrowing(2);
    let captures = vec![receipt("a").capture_ref()];
    grouped.statements[0].history = Some(DerivedHistoryMatch::NoMatch { captures: captures.clone() });
    grouped.statements[1].history = Some(exact("41", "7", DerivedPlanLink::Historical));
    grouped.evidence = vec![receipt("b")];
    let case = case([DerivedParticipant { narrowed: vec![grouped], ..head("61") }]);
    assert_eq!(case.searched().cloned().collect::<Vec<_>>(), captures);
    for name in ["b", "7"] {
        assert!(case.evidence().any(|known| *known == receipt(name)), "{name}");
    }
}

#[test]
fn a_missing_proof_has_a_reason_that_can_be_stored() {
    let read = |unproven: DerivedUnproven| {
        let mut case = DerivedParticipants::default();
        case.add(head("61").unproven_because(unproven)).map(|_| assert_eq!(read_back(&case), case))
    };
    assert_eq!(head("61").unproven_because(DerivedUnproven::Ended).unproven[0].when, [DerivedWhen::look(FIRST)]);
    let of_no_time = DerivedUnprovenAt { reason: DerivedUnproven::Ended, when: vec![] };
    let of_no_time = DerivedParticipant { unproven: vec![of_no_time], ..head("61") };
    assert!(DerivedParticipants::default().add(of_no_time).is_err());
    assert!(read(DerivedUnproven::ReadStopped { stop: CollectionStop::Pressure }).is_ok());
    assert!(read(DerivedUnproven::UntestedLock { native_kind: "KEY RANGE".into() }).is_ok());
    assert!(read(DerivedUnproven::UntestedLock { native_kind: String::new() }).is_err());
    assert!(read(DerivedUnproven::UntestedSituation { native_kind: "TWO REQUESTS".into() }).is_ok());
    assert!(read(DerivedUnproven::UntestedSituation { native_kind: String::new() }).is_err());
    let refused = |refusal| read(DerivedUnproven::Refused { refusal });
    assert!(refused(SourceRefusal::missing_right(&[DeclaredRight::everywhere("SEE LOCKS")])).is_ok());
    assert!(refused(SourceRefusal::missing_right(&[DeclaredRight::everywhere("")])).is_err());
    assert!(refused(SourceRefusal::missing_right(&[])).is_err());
    assert!(refused(SourceRefusal::switched_off("lock_history")).is_ok());
    assert!(refused(SourceRefusal::switched_off("")).is_err());
    assert!(refused(SourceRefusal::NOT_OFFERED).is_ok());
    let words = culprit_model::catalog_key!("collection.read_refused.not_set_up");
    assert!(refused(SourceRefusal::not_set_up("tools.read", words)).is_ok());
    assert!(refused(SourceRefusal::not_set_up("", words)).is_err());
    let nobody_wrote_it = culprit_model::catalog_key!("collection.nobody_wrote_this");
    assert!(refused(SourceRefusal::not_set_up("tools.read", nobody_wrote_it)).is_err());
}

#[test]
fn a_status_needs_somebody_who_can_carry_it() {
    let can_carry = |case: &DerivedParticipants| {
        [
            Status::Unestablished,
            Status::ActorOnly,
            Status::Ring,
            Status::CandidatesOnly,
            Status::Narrowed,
            Status::PartConfirmed,
            Status::StatementConfirmed,
        ]
        .into_iter()
        .filter(|status| case.allows(*status))
        .collect::<Vec<_>>()
    };
    assert_eq!(can_carry(&DerivedParticipants::default()), [Status::Unestablished]);
    // Who only waited, or was only there, is nobody's cause.
    let bystanders = case([affected("75"), seen("80", Role::Context, FIRST, None)]);
    assert_eq!(can_carry(&bystanders), [Status::Unestablished]);
    assert_eq!(can_carry(&case([head("61")])), [Status::Unestablished, Status::ActorOnly]);
    let owner = ActivityWaitOwner::Session { id: "61".into(), generation: None };
    let owner = Some(DerivedActor::WaitOwner(owner));
    let mut unknown = DerivedParticipant::new(owner, DerivedWhen::look(FIRST), [Role::HeadBlocker]);
    unknown.evidence.push(sample());
    assert_eq!(can_carry(&case([unknown])), [Status::Unestablished]);
    let candidate = case([with(head("61"), supported("s"))]);
    assert_eq!(can_carry(&candidate), [Status::Unestablished, Status::ActorOnly, Status::CandidatesOnly]);
    let grouped = case([DerivedParticipant { narrowed: vec![narrowing(1)], ..head("61") }]);
    assert_eq!(can_carry(&grouped), [Status::Unestablished, Status::ActorOnly, Status::Narrowed]);
    let proven = case([with(head("61"), responsible(native("s"), DerivedStatementProof::RunningTask))]);
    let confirmed = [Status::Unestablished, Status::ActorOnly, Status::CandidatesOnly, Status::StatementConfirmed];
    assert_eq!(can_carry(&proven), confirmed);
    // The same proof for the middle of a chain, or for another moment, confirms nothing about the end of one.
    let middle = seen("61", Role::IntermediateBlocker, FIRST, Some(true));
    let middle = case([with(middle, responsible(native("s"), DerivedStatementProof::RunningTask))]);
    assert_eq!(can_carry(&middle), confirmed[..3]);
    let other = seen("61", Role::HeadBlocker, LATER, Some(false));
    let other = case([with(other, responsible(native("s"), DerivedStatementProof::RunningTask))]);
    assert_eq!(can_carry(&other), confirmed[..2]);
    let DerivedParticipantStatement::Responsible { statement } =
        responsible(native("s"), DerivedStatementProof::RunningTask)
    else {
        unreachable!()
    };
    let against = vec![native("other")];
    let disputed = with(head("61"), DerivedParticipantStatement::Disputed { statement, against });
    assert!(DerivedParticipants::default().add(disputed.clone()).is_err(), "nobody could see what it is about");
    let disputed = with(disputed, supported("other"));
    assert_eq!(can_carry(&case([disputed])), confirmed[..3]);
    let mut limited = DerivedParticipants::default();
    let limit = ResponsiblePart::new(
        DerivedPartKind::ServiceLimit,
        "workers",
        DerivedPartProof::ReachedLimit,
        vec![receipt("part")],
    );
    limited.blame(limit.unwrap()).unwrap();
    assert_eq!(can_carry(&limited), [Status::Unestablished, Status::PartConfirmed]);
    let mut likely = DerivedParticipants::default();
    likely
        .blame(
            ResponsiblePart::new(DerivedPartKind::Login, "shop", DerivedPartProof::Likely, vec![receipt("part")])
                .unwrap(),
        )
        .unwrap();
    assert_eq!(can_carry(&likely), [Status::Unestablished, Status::CandidatesOnly]);
}

fn verdict(status: Status) -> CaseVerdict {
    let confidence = DerivedConfidence { level: Confidence::Medium, reasons: vec![] };
    let impact = DerivedImpact { score: 40.0, waiting: None, shares: vec![], over_day: vec![] };
    CaseVerdict { status, headline: None, confidence, impact }
}

/// The members of a ring with what each of them waited with. The server ended the first one.
fn ring(sessions: &[&str]) -> DerivedParticipants {
    let took_part = |(at, session): (usize, &&str)| {
        let mut member = seen(session, Role::IntermediateBlocker, FIRST, Some(true));
        if at == 0 {
            member.roles[0].roles.insert(Role::Ended);
        }
        let statement = DerivedStatement::new(sql(&format!("UPDATE t{session} SET n = ?")));
        member.statements = vec![DerivedParticipantStatement::InRing { statement, relations: at_first() }];
        member
    };
    case(sessions.iter().enumerate().map(took_part))
}

fn waits_for(mut case: DerivedParticipants, waits: &[(&str, &str)]) -> DerivedParticipants {
    for (waiter, blocker) in waits {
        case.connect(edge(waiter, blocker, 5)).unwrap();
    }
    case
}

#[test]
fn whoever_waited_in_a_ring_is_never_the_one_to_blame() {
    let around = [("61", "62"), ("62", "61")];
    let only_a_ring = |case: &DerivedParticipants| {
        assert!(case.is_valid() && case.allows(Status::Ring));
        for claimed in [Status::ActorOnly, Status::CandidatesOnly, Status::Narrowed, Status::StatementConfirmed] {
            assert!(!case.allows(claimed), "{claimed:?}: {case:?}");
        }
    };
    only_a_ring(&waits_for(ring(&["61", "62"]), &around));
    // Whatever somebody saved beside it.
    for known in [supported("s"), responsible(native("s"), DerivedStatementProof::RunningTask)] {
        let mut blamed = ring(&["61", "62"]);
        blamed.entries[0].statements.push(known);
        only_a_ring(&waits_for(blamed, &around));
    }
    let mut chain = ring(&["61", "62"]);
    chain.connect(edge("61", "62", 5)).unwrap();
    assert!(!chain.allows(Status::Ring), "the waits don't lead back");
}

#[test]
fn a_list_has_two_of_those_who_waited_for_each_other_in_the_order_of_their_waits() {
    let listed = |participants| {
        let case = DerivedCase::new(verdict(Status::Ring), vec![], participants);
        let Some(ListedStatements::Ring(ListedRing { first, more })) = case.listed_statements() else {
            panic!("{:?}", case.listed_statements())
        };
        let told = first.into_iter().map(|one| {
            let session = one.actor.as_ref().and_then(DerivedActor::session).unwrap().id;
            (session, one.sql.unwrap(), one.was_ended)
        });
        (told.collect::<Vec<_>>(), more)
    };
    let told = |session: &str, was_ended| (session.to_owned(), format!("UPDATE t{session} SET n = ?"), was_ended);
    let two = waits_for(ring(&["82", "81"]), &[("82", "81"), ("81", "82")]);
    assert_eq!(listed(two), (vec![told("82", true), told("81", false)], 0));
    // 82 waited for 83, although 81 stands before that one in the case. 90 only waits, and 70 is behind them.
    let mut three = ring(&["82", "81", "83"]);
    three.add(affected("90")).unwrap();
    three.add(head("70")).unwrap();
    let three = waits_for(three, &[("90", "82"), ("82", "83"), ("83", "81"), ("83", "70"), ("81", "82")]);
    assert_eq!(listed(three), (vec![told("82", true), told("83", false)], 1));
}

/// Whoever worked for the job has to have held up somebody at that same look.
#[test]
fn a_part_counts_only_for_the_look_at_which_its_worker_held_up_the_others() {
    let worked = |entry: DerivedParticipant, at: &str| {
        let mut case = case([entry]);
        let (participant, when) = (case.entries[0].id().to_owned(), vec![DerivedWhen::look(at)]);
        let proof = DerivedPartProof::RanAsParticipant { participant, when };
        let job = ResponsiblePart::new(DerivedPartKind::Job, "nightly", proof, vec![receipt("part")]);
        case.blame(job.unwrap()).unwrap();
        case.allows(Status::PartConfirmed)
    };
    assert!(worked(head("61"), FIRST));
    assert!(!worked(head("61"), "2026-11-13T11:01:00Z"), "at another look it could have done anything");
    let mut waited = head("75");
    waited.roles[0].roles = [Role::Affected].into();
    assert!(!worked(waited, FIRST));
}

#[test]
fn a_statement_can_be_proven_only_for_a_look_whose_time_is_known() {
    let relation = head("61").own_look();
    assert_eq!((&relation.when, &relation.request), (&DerivedWhen::look(FIRST), &key("61").request));
    let evidence = [receipt("61")];
    let prove = |relation: &DerivedRelation| {
        head("61").responsible(relation, &DerivedStatementProof::RunningTask, &evidence).unwrap().statements[0].clone()
    };
    let DerivedParticipantStatement::Responsible { statement } = prove(&relation) else { panic!() };
    assert_eq!(statement.relations(), [relation]);
    let unknown = DerivedRelation::at(DerivedWhen::Unknown);
    assert!(matches!(prove(&unknown), DerivedParticipantStatement::Current { .. }));
    let supported = head("61").supported_in(unknown, &DerivedStatementSupport::OwnTransaction);
    assert_eq!(supported, head("61"));
}

#[test]
fn a_dispute_needs_somebody_else_who_is_named() {
    let disputed = |against: Vec<DerivedStatementIdentity>| {
        let DerivedParticipantStatement::Responsible { statement } =
            responsible(native("s"), DerivedStatementProof::RunningTask)
        else {
            unreachable!()
        };
        let disputed = DerivedParticipantStatement::Disputed { statement, against };
        DerivedParticipants::default().add(with(with(head("61"), supported("other")), disputed)).is_ok()
    };
    assert!(disputed(vec![native("other")]));
    assert!(!disputed(vec![]) && !disputed(vec![native("s")]) && !disputed(vec![native("nobody")]));
}

#[test]
fn a_proof_can_be_kept_for_a_part_of_its_waits() {
    let at = |at: &str| DerivedRelation::at(DerivedWhen::look(at));
    let proof = DerivedStatementProof::RunningTask;
    let statement = DerivedStatement::new(sql("DELETE FROM a"));
    let both = vec![at(FIRST), at(LATER)];
    let proven = ResponsibleStatement::new(native("s"), statement, both, proof, vec![receipt("61")]).unwrap();
    let later = proven.only_for(|relation| relation.when.is_look_at(LATER)).unwrap();
    assert_eq!((later.relations(), later.statement()), (&[at(LATER)][..], proven.statement()));
    assert_eq!(proven.only_for(|_| false), None);
}

#[test]
fn a_second_reason_for_a_statement_is_added_once() {
    let twice = head("61")
        .supported(&DerivedStatementSupport::OwnTransaction)
        .supported(&DerivedStatementSupport::HeldScarceResource)
        .supported(&DerivedStatementSupport::OwnTransaction);
    let DerivedParticipantStatement::Supported { support, .. } = &twice.statements[0] else { panic!("{twice:?}") };
    let why: Vec<_> = support.iter().map(|reason| &reason.why).collect();
    assert_eq!(why, [&DerivedStatementSupport::OwnTransaction, &DerivedStatementSupport::HeldScarceResource]);
}

#[test]
fn passwords_in_client_names_are_hidden() {
    let mut entry = head("61");
    entry.client_library = Some(serde_json::from_value("lib;Password=hunter2".into()).unwrap());
    let mut case = case([entry]);
    assert!(serde_json::to_string(&case).unwrap().contains("hunter2"));
    case.hide_secrets();
    assert!(!serde_json::to_string(&case).unwrap().contains("hunter2"));
}

/// A row whose key the server names by a hash.
fn locked_row(hash: &str) -> ObservedWaitResource {
    const ROWS: &str = "KEY: 5:72057594043432960";
    ObservedWaitResource {
        kind: culprit_model::wait_resources::WaitResourceKind::DataLock,
        native: NativeIdentity::withheld(ROWS, format!("{ROWS} ({hash})")),
    }
}

/// The hash of a locked row's key has no secret, so whoever may not see values doesn't get it. The operator's own store
/// does, because nothing else names the row.
#[test]
fn only_the_operators_store_has_the_hash_of_a_locked_row() {
    use culprit_model::advice_sql::for_any_reader;

    let row_of = locked_row;
    let held = |hash: &str| vec![DerivedRelation::at(DerivedWhen::look(FIRST)).holding(row_of(hash))];
    let reason = |hash| DerivedReason { why: DerivedStatementSupport::WritesBlockedObject, relations: held(hash) };
    let text =
        |id: &str| DerivedStatement { identity: Some(native(id)), ..DerivedStatement::new(sql("UPDATE a SET b = ?")) };
    let proven = |id: &str, hash| {
        let proof = DerivedStatementProof::RunningTask;
        ResponsibleStatement::new(native(id), text(id), held(hash), proof, vec![receipt("61")]).unwrap()
    };
    let mut waiter = affected("73");
    waiter.sightings[0].wait = Some(DerivedSightingWait {
        wait_type: Some("LCK_M_U".into()),
        resources: vec![row_of("in-sighting")],
        elapsed_ms: None,
    });
    let holder = DerivedParticipant {
        statements: vec![
            DerivedParticipantStatement::Supported { statement: text("a"), support: vec![reason("in-reason")] },
            DerivedParticipantStatement::Disputed { statement: proven("b", "in-dispute"), against: vec![native("a")] },
            DerivedParticipantStatement::Responsible { statement: proven("c", "in-proof") },
        ],
        narrowed: vec![DerivedNarrowing { relations: held("in-narrowing"), ..narrowing(2) }],
        ..head("61")
    };
    let saved = DerivedParticipants {
        entries: vec![waiter, holder],
        edges: vec![DerivedWaitEdge {
            resource: Some(DerivedWaitResource::Identified { resource: row_of("in-edge") }),
            ..edge("73", "61", 900)
        }],
        shared_waits: vec![DerivedSharedWait {
            observed_at: FIRST.into(),
            waited_for: Contended::Resource(row_of("in-shared-wait")),
            object: Some("dbo.orders".into()),
            object_seen_at: Some(FIRST.into()),
            object_kind: None,
            being_changed: None,
            by_type: vec![DerivedWaitCount { wait_type: "LCK_M_U".into(), waiters: 4 }],
            longest_ms: None,
            evidence: vec![receipt("73")],
        }],
        ..DerivedParticipants::default()
    };
    let places = ["in-sighting", "in-reason", "in-dispute", "in-proof", "in-narrowing", "in-edge", "in-shared-wait"];
    let written = || serde_json::to_string(&saved).unwrap();
    let hashes_in = |text: &str| places.into_iter().filter(|place| text.contains(place)).collect::<Vec<_>>();
    assert_eq!(hashes_in(&written()), places);
    let shown = for_any_reader(written);
    assert_eq!(hashes_in(&shown), Vec::<&str>::new());
    assert!(
        (1..=places.len())
            .all(|number| shown.contains(&format!("KEY: 5:72057594043432960\",\"original\":\"withheld-{number}\""))),
        "{shown}"
    );
}

/// The digest of a poll's row changes with the hash of the lock in it, so it would confirm a guess of the hash.
#[test]
fn two_polls_that_differ_only_in_a_hidden_hash_look_the_same_without_the_originals() {
    use culprit_model::{AdviceDisclosure, Roster, advice_sql::with_roster_presentation};

    let read = |hash: &str| {
        let resource = locked_row(hash);
        let row = digest(serde_json::to_string(&resource).unwrap().as_bytes());
        let of_the_poll = |name: &str| DiagnosticEvidenceRef {
            manifest_sha256: digest(row.as_bytes()).into(),
            payload_sha256: row.clone().into(),
            ..receipt(name)
        };
        DerivedParticipants {
            entries: vec![affected("73"), head("61")],
            edges: vec![DerivedWaitEdge {
                resource: Some(DerivedWaitResource::Identified { resource }),
                evidence: vec![of_the_poll("73"), of_the_poll("61")],
                ..edge("73", "61", 900)
            }],
            ..DerivedParticipants::default()
        }
    };
    let shown = |disclosure, hash| {
        let roster = Roster::new([], &[]).unwrap();
        with_roster_presentation(&roster, disclosure, || serde_json::to_string(&read(hash)).unwrap())
    };
    let [one, other] = ["8194443284a0", "98ec012aa510"];
    assert_eq!(shown(AdviceDisclosure::Redacted, one), shown(AdviceDisclosure::Redacted, other));
    assert_ne!(shown(AdviceDisclosure::Granted, one), shown(AdviceDisclosure::Granted, other));
    assert_ne!(serde_json::to_string(&read(one)).unwrap(), serde_json::to_string(&read(other)).unwrap());
}

#[test]
fn a_search_counts_only_in_a_capture_that_the_analysis_read() {
    let searched = receipt("a").capture_ref();
    let mut statement = supported("s");
    history(&mut statement, DerivedHistoryMatch::NoMatch { captures: vec![searched.clone()] });
    assert_eq!(case([with(head("61"), statement)]).searched().collect::<Vec<_>>(), [&searched]);
    let description: DerivedDiagnosisDescription = serde_json::from_value(serde_json::json!({
        "analysis_id": digest(b"analysis"),
        "analyzer": {"component": "analyzer", "version": "1", "revision": null},
        "rules_version": "1",
        "language": "en",
        "display": {"connection_alias": "shop", "environment": null, "database_name": null},
        "recorded_at": LATER,
        "observed_from": FIRST,
        "observed_until": LATER,
        "judged_read_from": LATER,
        "judged_read_until": LATER,
        "inputs": [DerivedInputReference {
            capture: searched.clone(),
            role: culprit_model::derived_diagnosis::DerivedInputRole::Observation,
            catalog: None,
        }],
        "origin": culprit_model::AnalysisOrigin::Collected,
        "input_read_complete": true,
        "counts": {"incidents": 0, "findings": 0, "changes": 0},
        "output_coverage": {
            "incidents": {"state": "evaluated"}, "findings": {"state": "evaluated"}, "changes": {"state": "evaluated"}
        },
        "finding_evaluations": crate::derived_diagnosis::DerivedFindingEvaluations::default(),
        "change_evaluations": [],
        "context_issues": []
    }))
    .unwrap();
    assert!(description.contains_capture(&searched));
    assert!(!description.contains_capture(&receipt("b").capture_ref()));
}

/// The server can keep the last batch of an idle session and name no statement in it.
#[test]
fn an_answer_shows_the_last_batch_of_an_idle_session_and_says_that_it_is_a_whole_one() {
    let batch = "UPDATE orders SET state = ?; SELECT ? FROM totals";
    let idle = |text: DefinitionPayload| {
        let code = RequestCode { content: CodeContent::Batch { text }, ..RequestCode::sent(sql(batch)).unwrap() };
        let mut idle = row("61");
        idle.key.request = None;
        (idle.idle, idle.statement_identity, idle.query_hash) = (true, None, None);
        idle.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        idle.previous = Some(PreviousRequest::Code { code });
        DerivedParticipant::from_activity(&idle, [Role::HeadBlocker], FIRST, Some(false), receipt("61"))
    };
    let answered = |blocker: DerivedParticipant| {
        let case = DerivedCase::new(verdict(Status::CandidatesOnly), vec![], case([affected("62"), blocker]));
        (case.first_statement().unwrap().0, case.first_sql().map(|sql| sql.into_owned()))
    };
    let suspected = |blocker: DerivedParticipant| {
        let shown = DerivedRelation::at(DerivedWhen::look(FIRST));
        blocker.supported_by_its_last_request(shown, &DerivedStatementSupport::LastRequestChangesObject)
    };
    let suspected_batch = (AnsweredStatementKind::SupportedBatch, Some(batch.to_owned()));
    assert_eq!(answered(suspected(idle(sql(batch)))), suspected_batch);
    // Nobody could read it. Then no answer claims to show one.
    let unread = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    assert_eq!(answered(suspected(idle(unread))), (AnsweredStatementKind::Supported, None));
    // Without a reason it isn't suspected, and what waited says more.
    let waited = (AnsweredStatementKind::Suffered, Some("UPDATE orders SET state = ?".to_owned()));
    assert_eq!(answered(idle(sql(batch))), waited);
}

/// Then nothing measured what it did, and the case can only say that it was there.
#[test]
fn whoever_was_only_at_the_object_was_there_at_every_look() {
    let there = || head("61").holding(DerivedHolding::OnAffectedObject);
    let measured = || head("61").holding(DerivedHolding::NotMeasured);
    assert!(there().was_only_at_affected_object());
    assert!(!measured().was_only_at_affected_object());
    assert!(!head("61").was_only_at_affected_object(), "nobody said what it had");
    let mut both = there();
    both.sightings.extend(measured().sightings);
    assert!(!both.was_only_at_affected_object());
}
