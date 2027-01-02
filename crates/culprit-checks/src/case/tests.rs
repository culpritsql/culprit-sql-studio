use super::{Case, CaseExplanation, JudgedExplanation, Role, Statement, Status};
use crate::blocking::made_up_engine::{self, ANYBODY, Point, request};
use culprit_model::{
    ActivityKey, Counter, NativeIdentity, NativePlanIdentity, NativeQueryIdentity, SharedResourceKind,
    derived_diagnosis::{
        DerivedClaimKind as Claim, DerivedLockBasis, DerivedPartKind, DerivedPlanLink, DerivedSessionState,
        DerivedTransactionStart, DerivedUnseen, DerivedWaitBasis,
    },
    i18n::{Message, ReportText},
    message,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    redact::redact_message_values,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    ActivityWaitOwner, DiagnosticEvidenceRef, TransactionWaitOwner,
    activity::{CodeContent, CodeIdentity, CodePhase, CountedWaiters, RequestCode},
    blocking::Contended,
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{
            DerivedActor, DerivedEarlierText, DerivedHistoryMatch, DerivedHistoryPlan, DerivedHolding,
            DerivedNarrowing, DerivedPartProof, DerivedParticipant, DerivedParticipants, DerivedReason,
            DerivedRelation, DerivedRolesAt, DerivedSharedWait, DerivedSighting, DerivedSightingWait, DerivedStatement,
            DerivedStatementIdentity, DerivedStatementProof, DerivedStatementSupport, DerivedTransaction,
            DerivedUnproven, DerivedUnprovenAt, DerivedWaitBlocker, DerivedWaitCount, DerivedWaitEdge,
            DerivedWaitResource, DerivedWhen, MAX_PARTICIPANTS, ResponsiblePart, ResponsibleStatement,
        },
    },
};

pub(super) const OWN_TRANSACTION: DerivedStatementProof =
    DerivedStatementProof::StatementTransaction { basis: DerivedLockBasis::ServerListed };
pub(super) const FIRST: &str = "2026-11-13T11:00:00Z";
pub(super) const LATER: &str = "2026-11-13T11:01:00Z";

/// Sessions have numbers, because the made-up engine numbers its rows by them.
fn receipt(session: &str) -> DiagnosticEvidenceRef {
    made_up_engine::receipt(&request(session))
}

/// A sentence as a person reads it in a saved incident, which hides every text that doesn't say it is a name.
pub(super) fn saved(said: &Message) -> String {
    let mut saved = said.clone();
    redact_message_values(&mut saved, &|_| "?".to_owned());
    saved.render()
}

pub(super) fn sql(text: &str) -> DefinitionPayload {
    DefinitionPayload::from_redacted_text(text.into())
}

pub(super) fn row(session: &str) -> Point {
    Point { command: Some("CHANGE".into()), ..request(session) }
}

pub(super) fn from_row(row: &Point, role: Role, at: &str, waited: Option<bool>) -> DerivedParticipant {
    DerivedParticipant::from_activity(row, [role], at, waited, receipt(&row.key.session.id))
}

pub(super) fn seen(session: &str, role: Role, at: &str, waited: Option<bool>) -> DerivedParticipant {
    from_row(&row(session), role, at, waited)
}

pub(super) fn head(session: &str) -> DerivedParticipant {
    seen(session, Role::HeadBlocker, FIRST, Some(false))
}

/// The same as `head`, for another request or another login under the same number.
fn head_of(key: ActivityKey) -> DerivedParticipant {
    let row = Point { key, ..row("61") };
    let mut entry = head("61");
    entry.sightings[0].evidence = made_up_engine::receipt(&row);
    entry.actor = Some(DerivedActor::Activity(row.key));
    entry
}

pub(super) fn affected(session: &str) -> DerivedParticipant {
    seen(session, Role::Affected, FIRST, Some(true))
}

pub(super) fn edge(waiter: &str, blocker: &str, elapsed_ms: u64) -> DerivedWaitEdge {
    DerivedWaitEdge {
        waiter: waiter.into(),
        blocker: DerivedWaitBlocker::Participant { id: blocker.into() },
        observed_at: FIRST.into(),
        wait_type: Some("ROW_LOCK".into()),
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

pub(super) fn case(entries: impl IntoIterator<Item = DerivedParticipant>) -> Case {
    let mut case = Case::default();
    for entry in entries {
        case.add(entry).unwrap();
    }
    case
}

/// Merges a later reading, and returns whom the two disagree about.
fn merged(known: &mut Case, later: Case) -> Vec<String> {
    known.disagreements.clear();
    known.merge(later.participants).unwrap();
    known.disagreements.clone()
}

fn query(id: &str) -> NativeQueryIdentity {
    NativeQueryIdentity { query_id: id.into(), qualifiers: Default::default() }
}

pub(super) fn native(id: &str) -> DerivedStatementIdentity {
    DerivedStatementIdentity::Native(NativeIdentity::new(id))
}

pub(super) fn look(at: &str) -> DerivedRelation {
    DerivedRelation::at(DerivedWhen::look(at))
}

/// Proven for the first look.
pub(super) fn responsible(identity: DerivedStatementIdentity, proof: DerivedStatementProof) -> Statement {
    proven_for(look(FIRST), identity, proof)
}

pub(super) fn proven_for(
    relation: DerivedRelation,
    identity: DerivedStatementIdentity,
    proof: DerivedStatementProof,
) -> Statement {
    let statement = DerivedStatement::new(sql("INSERT INTO totals SELECT ?"));
    let evidence = vec![receipt("7")];
    // The server is asked about a lock, and its answer stands with that read. When a transaction began is in the row.
    let concluded = DerivedStatementProof::StatementTransaction { basis: DerivedLockBasis::ConcludedFromTransaction };
    let relation = if proof == concluded { relation } else { relation.said_in(&evidence[0].capture_ref()) };
    Statement::Responsible {
        statement: ResponsibleStatement::new(identity, statement, vec![relation], proof, evidence).unwrap(),
    }
}

/// Supported for the first look.
pub(super) fn supported_by(
    id: &str,
    support: DerivedStatementSupport,
    history: Option<DerivedHistoryMatch>,
) -> Statement {
    let known = DerivedStatement::new(sql("UPDATE a SET b = ?"));
    Statement::Supported {
        statement: DerivedStatement { identity: Some(native(id)), history, ..known },
        support: vec![DerivedReason { why: support, relations: vec![look(FIRST)] }],
    }
}

pub(super) fn supported(id: &str) -> Statement {
    supported_by(id, DerivedStatementSupport::WritesBlockedObject, None)
}

pub(super) fn with(mut entry: DerivedParticipant, statement: Statement) -> DerivedParticipant {
    entry.statements.push(statement);
    entry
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

pub(super) fn part(kind: DerivedPartKind, proof: DerivedPartProof) -> ResponsiblePart {
    ResponsiblePart::new(kind, "nightly", proof, vec![receipt("8")]).unwrap()
}

pub(super) fn job_of(participant: &str) -> ResponsiblePart {
    let when = vec![DerivedWhen::look(FIRST)];
    part(DerivedPartKind::Job, DerivedPartProof::RanAsParticipant { participant: participant.into(), when })
}

#[test]
fn a_known_head_is_only_an_actor_and_the_sql_it_runs_now_is_context() {
    let case = case([head("61")]);
    assert_eq!(case.attribution(), Status::ActorOnly);
    assert!(matches!(case.participants.entries[0].statements[..], [Statement::Current { .. }]));
    assert!(case.participants.is_valid());
    let idle = Point { open_transactions: Some(1), ..made_up_engine::idle_session("61") };
    let mut idle_head = Case::default();
    idle_head.add(from_row(&idle, Role::HeadBlocker, FIRST, Some(false))).unwrap();
    assert_eq!(idle_head.attribution(), Status::ActorOnly);
}

#[test]
fn who_only_waited_or_was_there_has_no_candidate_and_no_cause() {
    assert_eq!(case([affected("75")]).attribution(), Status::Unestablished);
    for role in [Role::Affected, Role::Context] {
        for statement in [supported("s"), responsible(native("s"), DerivedStatementProof::RunningTask)] {
            let entry = with(seen("75", role, FIRST, None), statement);
            assert!(Case::default().add(entry.clone()).is_err(), "{role:?}");
            // Nobody gets around the rule with participants that an engine put together by itself.
            let mut unchecked = DerivedParticipants::default();
            unchecked.add(entry).unwrap();
            assert!(Case::default().merge(unchecked).is_err(), "{role:?}");
        }
    }
}

#[test]
fn a_head_needs_a_complete_reading_that_saw_it_wait_for_nobody() {
    for waited in [None, Some(true)] {
        assert!(Case::default().add(seen("61", Role::HeadBlocker, FIRST, waited)).is_err());
    }
    let mut unchecked = DerivedParticipants::default();
    unchecked.add(seen("61", Role::HeadBlocker, FIRST, None)).unwrap();
    assert!(Case::default().merge(unchecked).is_err());
    let last_known = case([seen("61", Role::LastKnownBlocker, FIRST, None)]);
    assert_eq!(last_known.attribution(), Status::Unestablished);
    // It can wait at another moment, and not at the one for which it is the head.
    let mut waited = case([head("61"), affected("75")]);
    assert!(waited.connect(edge("61", "75", 5)).is_err());
    waited.connect(DerivedWaitEdge { observed_at: LATER.into(), ..edge("61", "75", 5) }).unwrap();
    assert!(waited.participants.is_valid());
    // A prepared transaction has no session that could wait. An active one has.
    let owner = |owner| {
        let owner = ActivityWaitOwner::Transaction { native_id: "900".into(), owner };
        let actor = Some(DerivedActor::WaitOwner(owner));
        let mut entry = DerivedParticipant::new(actor, DerivedWhen::look(FIRST), [Role::HeadBlocker]);
        entry.evidence.push(receipt("75"));
        entry
    };
    assert_eq!(case([owner(TransactionWaitOwner::Prepared)]).attribution(), Status::ActorOnly);
    assert!(Case::default().add(owner(TransactionWaitOwner::Active)).is_err());
}

#[test]
fn a_session_number_without_its_generation_identifies_nobody() {
    let holder = |generation: Option<&str>| {
        let owner = ActivityWaitOwner::Session { id: "61".into(), generation: generation.map(Into::into) };
        let actor = Some(DerivedActor::WaitOwner(owner));
        let mut entry = DerivedParticipant::new(actor, DerivedWhen::look(FIRST), [Role::Holder]);
        entry.evidence.push(receipt("75"));
        entry
    };
    assert_eq!(case([holder(Some("g1"))]).attribution(), Status::ActorOnly);
    assert_eq!(case([holder(None)]).attribution(), Status::Unestablished);
    // The same number twice may be two sessions, so they don't become one.
    assert_eq!(case([holder(None), holder(None)]).participants.entries.len(), 2);
    assert_eq!(case([holder(Some("g1")), holder(Some("g1"))]).participants.entries.len(), 1);
}

#[test]
fn only_the_end_of_a_chain_confirms_a_statement() {
    let ran = |id: &str| responsible(native(id), DerivedStatementProof::RunningTask);
    let middle = with(seen("70", Role::IntermediateBlocker, FIRST, Some(true)), ran("middle"));
    assert_eq!(case([middle.clone()]).attribution(), Status::Unestablished);
    assert_eq!(case([middle.clone(), head("61")]).attribution(), Status::ActorOnly);
    assert_eq!(case([middle, with(head("61"), ran("head"))]).attribution(), Status::StatementConfirmed);
    // Nobody saw whether the last known one waited too, so not even a proof of its own would end the chain.
    let last = seen("61", Role::LastKnownBlocker, FIRST, None);
    assert!(Case::default().add(with(last.clone(), ran("last"))).is_err());
    assert_eq!(case([with(last, supported("last"))]).attribution(), Status::CandidatesOnly);
    assert_eq!(case([with(head("61"), supported("s"))]).attribution(), Status::CandidatesOnly);
}

/// Whoever waits itself can only be responsible through something that it had, never through its place in a line. A new kind
/// of proof has to say here which of them it is.
#[test]
fn whoever_waited_is_only_responsible_for_something_that_it_had() {
    let shows_that_it_had_something = |proof: &DerivedStatementProof| match proof {
        DerivedStatementProof::MeasuredWork | DerivedStatementProof::AskedForIt => false,
        DerivedStatementProof::RunningTask
        | DerivedStatementProof::StatementReservation
        | DerivedStatementProof::StatementTransaction { .. }
        | DerivedStatementProof::WholeTransaction => true,
    };
    for proof in [
        DerivedStatementProof::MeasuredWork,
        DerivedStatementProof::AskedForIt,
        DerivedStatementProof::WholeTransaction,
        DerivedStatementProof::RunningTask,
        DerivedStatementProof::StatementReservation,
        OWN_TRANSACTION,
    ] {
        let is_proof = super::proves(&proof, Role::IntermediateBlocker);
        assert!(!is_proof || shows_that_it_had_something(&proof), "{proof:?}");
    }

    let in_line = |at| {
        let statement = DerivedStatement::new(sql("ALTER TABLE orders ADD COLUMN late INT"));
        let statement = DerivedStatement { identity: Some(native("in line")), ..statement };
        Statement::InLine { statement, relations: vec![look(at)] }
    };
    let middle = |known| with(seen("70", Role::IntermediateBlocker, FIRST, Some(true)), known);
    assert_eq!(case([middle(in_line(FIRST))]).attribution(), Status::Unestablished);
    assert_eq!(case([middle(in_line(FIRST)), head("61")]).attribution(), Status::ActorOnly);
    // It has a meaning only for a session that waited, and only for the time at which it did.
    assert!(Case::default().add(with(head("61"), in_line(FIRST))).is_err());
    let stands = |at| {
        let judged = case([middle(in_line(at))]).judge(ANYBODY);
        judged.participants.entries[0].statements.iter().any(|known| matches!(known, Statement::InLine { .. }))
    };
    assert!(stands(FIRST) && !stands(LATER));
}

#[test]
fn a_part_is_the_cause_before_the_statements_that_only_contributed() {
    let mut worked = DerivedParticipant::new(None, DerivedWhen::look(FIRST), [Role::Contributor]);
    worked
        .statements
        .push(responsible(DerivedStatementIdentity::QueryHistory(query("41")), DerivedStatementProof::MeasuredWork));
    let mut limited = case([worked]);
    limited.blame(part(DerivedPartKind::ServiceLimit, DerivedPartProof::ReachedLimit)).unwrap();
    assert_eq!(limited.attribution(), Status::PartConfirmed);
    // The statement that contributed most is still named.
    assert_eq!(limited.participants.entries[0].id(), "41");

    let mut blocked = case([head("61"), affected("75")]);
    assert!(blocked.blame(job_of("75")).is_err() && blocked.blame(job_of("99")).is_err());
    blocked.blame(job_of("61")).unwrap();
    assert_eq!(blocked.attribution(), Status::PartConfirmed);
    let ran = responsible(native("s"), DerivedStatementProof::RunningTask);
    let mut both = case([with(head("61"), ran)]);
    both.blame(job_of("61")).unwrap();
    assert_eq!(both.attribution(), Status::StatementConfirmed);
    let mut holder = case([seen("61", Role::Holder, FIRST, None)]);
    holder.blame(job_of("61")).unwrap();
    assert_eq!(holder.attribution(), Status::PartConfirmed);
}

#[test]
fn a_part_that_two_readings_found_is_one_part_with_all_that_is_known_of_it() {
    let named = || part(DerivedPartKind::Setting, DerivedPartProof::EngineReported);
    let known = || {
        let proof = DerivedPartProof::EngineReported;
        let known = ResponsiblePart::new(DerivedPartKind::Setting, "nightly", proof, vec![receipt("9")]).unwrap();
        known.identified(NativeIdentity::new("id")).unwrap().on("orders").unwrap().at("5").unwrap()
    };
    for (first, later) in [(named(), known()), (known(), named())] {
        let mut case = Case::default();
        case.blame(first).unwrap();
        case.blame(later).unwrap();
        let [joined] = &case.participants.parts[..] else { panic!("{:?}", case.participants.parts) };
        assert_eq!(joined.identity(), Some(&NativeIdentity::new("id")));
        assert_eq!((joined.object(), joined.value()), (Some("orders"), Some("5")));
        assert_eq!(joined.evidence().len(), 2);
    }
    let changes: [fn(ResponsiblePart) -> ResponsiblePart; 3] = [
        |part| part.identified(NativeIdentity::new("other")).unwrap(),
        |part| part.on("other").unwrap(),
        |part| part.at("6").unwrap(),
    ];
    for change in changes {
        let mut case = Case::default();
        case.blame(known()).unwrap();
        case.blame(change(known())).unwrap();
        assert_eq!(case.participants.parts.len(), 2);
    }
}

#[test]
fn a_part_follows_its_worker_into_the_case_that_it_joins() {
    let mut key = row("61").key;
    key.request.as_mut().unwrap().id = "2".into();
    let mut later = case([head_of(key)]);
    later.blame(job_of("61")).unwrap();
    let mut first = case([head("61")]);
    merged(&mut first, later);
    assert_eq!(first.participants.parts[0].worker(), Some("61/2"));
    assert!(first.participants.is_valid());
}

/// The first reading only heard of the session from others, and says why. That reason ends with the first row of it.
#[test]
fn a_session_that_a_later_reading_shows_was_not_unseen() {
    let key = row("61").key;
    let owner = ActivityWaitOwner::Session { id: key.session.id.clone(), generation: Some(key.session.generation) };
    let actor = Some(DerivedActor::WaitOwner(owner));
    let mut named = DerivedParticipant::new(actor, DerivedWhen::look(FIRST), [Role::LastKnownBlocker]);
    named.unseen = Some(DerivedUnseen::NotListed);
    named.evidence.push(receipt("75"));
    let mut case = case([named.clone()]);
    let unseen = |case: &Case| case.participants.entries[0].unseen.clone();
    case.add(named).unwrap();
    assert_eq!((case.participants.entries.len(), unseen(&case)), (1, Some(DerivedUnseen::NotListed)));
    case.add(head("61")).unwrap();
    assert_eq!((case.participants.entries.len(), unseen(&case)), (1, None));
    assert!(case.participants.is_valid());
}

#[test]
fn a_wait_that_two_readings_saw_is_listed_once() {
    let mut case = case([head("61"), affected("75")]);
    case.connect(DerivedWaitEdge { mode: Some("write".into()), ..edge("75", "61", 5) }).unwrap();
    let object = DerivedWaitEdge { object: Some("orders".into()), ..edge("75", "61", 9) };
    case.connect(DerivedWaitEdge { index: Some("by_id".into()), ..object }).unwrap();
    let [joined] = &case.participants.edges[..] else { panic!("{:?}", case.participants.edges) };
    assert_eq!((joined.mode.as_deref(), joined.object.as_deref()), (Some("write"), Some("orders")));
    assert_eq!(joined.index.as_deref(), Some("by_id"));
    assert_eq!(joined.elapsed_ms, Some(Counter::new(9)));
    let changes: [fn(&mut DerivedWaitEdge); 8] = [
        |edge| edge.observed_at = LATER.into(),
        |edge| edge.wait_type = Some("PAGE".into()),
        |edge| edge.mode = Some("read".into()),
        |edge| edge.object = Some("stock".into()),
        |edge| edge.index = Some("by_state".into()),
        |edge| edge.resource = Some(DerivedWaitResource::Lock { lock: "TABLE".into() }),
        |edge| edge.held_mode = Some("write".into()),
        |edge| edge.being_changed = Some(true),
    ];
    let mut full = case.clone();
    full.participants.edges[0].resource = Some(DerivedWaitResource::Lock { lock: "ROW".into() });
    full.participants.edges[0].held_mode = Some("read".into());
    full.participants.edges[0].being_changed = Some(false);
    for (at, change) in changes.into_iter().enumerate() {
        let mut other = full.participants.edges[0].clone();
        change(&mut other);
        let mut case = full.clone();
        case.connect(other).unwrap();
        assert_eq!(case.participants.edges.len(), 2, "{at}");
    }
    use DerivedWaitBasis::{Concluded, DeadlockReport, EngineReported, LockPair, OnlyCandidate};
    for (order, known) in [
        ([EngineReported, LockPair], LockPair),
        ([LockPair, EngineReported], LockPair),
        ([Concluded, EngineReported], EngineReported),
        ([EngineReported, Concluded], EngineReported),
        ([Concluded, LockPair], LockPair),
        ([LockPair, Concluded], LockPair),
        ([Concluded, Concluded], Concluded),
        ([OnlyCandidate, EngineReported], EngineReported),
        ([Concluded, OnlyCandidate], Concluded),
        ([OnlyCandidate, OnlyCandidate], OnlyCandidate),
        ([DeadlockReport, LockPair], DeadlockReport),
        ([EngineReported, DeadlockReport], DeadlockReport),
    ] {
        let mut case = Case { participants: full.participants.clone(), ..Case::default() };
        case.participants.edges.clear();
        for basis in order {
            case.connect(DerivedWaitEdge { basis, ..full.participants.edges[0].clone() }).unwrap();
        }
        let bases: Vec<_> = case.participants.edges.iter().map(|edge| edge.basis).collect();
        assert_eq!(bases, [known], "the better proof counts, whoever said so first");
    }
    let wait = DerivedSharedWait {
        observed_at: FIRST.into(),
        waited_for: Contended::Resource(page("7")),
        object: None,
        object_seen_at: None,
        object_kind: None,
        being_changed: None,
        by_type: vec![DerivedWaitCount { wait_type: "shared".into(), waiters: 11 }],
        longest_ms: None,
        evidence: vec![receipt("75")],
    };
    case.share(wait.clone()).unwrap();
    case.share(wait).unwrap();
    assert_eq!(case.participants.shared_waits.len(), 1);
}

#[test]
fn measured_work_confirms_a_contributor_and_never_a_blocker() {
    let measured =
        responsible(DerivedStatementIdentity::QueryHistory(query("41")), DerivedStatementProof::MeasuredWork);
    let work = |role| {
        let mut entry = DerivedParticipant::new(None, DerivedWhen::look(FIRST), [role]);
        entry.statements.push(measured.clone());
        entry
    };
    let contributor = case([work(Role::Contributor)]);
    assert_eq!(contributor.attribution(), Status::StatementConfirmed);
    assert_eq!(contributor.participants.entries[0].id(), "41");
    assert!(Case::default().add(with(head("61"), measured.clone())).is_err());
    // It used a lot, and it isn't why the others wait for the head.
    assert_eq!(case([work(Role::Contributor), head("61")]).attribution(), Status::ActorOnly);
    let mut both = head("61");
    both.roles[0].roles.insert(Role::Contributor);
    assert_eq!(case([with(both, measured)]).attribution(), Status::ActorOnly);
}

#[test]
fn a_later_reading_without_an_answer_changes_nothing() {
    let mut first = case([head("61"), affected("75")]);
    first.connect(edge("75", "61", 5)).unwrap();
    first.leave_out(3, 2);
    let before = first.clone();
    assert!(merged(&mut first, Case::default()).is_empty());
    assert_eq!(first, before);
}

#[test]
fn a_later_reading_joins_the_same_session_and_makes_it_stronger() {
    let mut first = case([seen("61", Role::LastKnownBlocker, FIRST, None), affected("75")]);
    first.connect(edge("75", "61", 5)).unwrap();
    let proven = proven_for(look(LATER), native("statement-61"), DerivedStatementProof::RunningTask);
    let mut found = seen("61", Role::HeadBlocker, LATER, Some(false));
    found.statements = vec![proven];
    // The later reading numbers its own participants, and its edge has to follow them.
    let mut later = case([affected("80"), found]);
    later.connect(DerivedWaitEdge { observed_at: LATER.into(), ..edge("80", "61", 9) }).unwrap();
    assert!(merged(&mut first, later).is_empty());
    let head = first.participants.get("61").unwrap();
    // What the first look couldn't know stays unknown for that look.
    let roles = |at, role| DerivedRolesAt { when: DerivedWhen::look(at), roles: [role].into() };
    assert_eq!(head.roles, [roles(FIRST, Role::LastKnownBlocker), roles(LATER, Role::HeadBlocker)]);
    assert_eq!(head.sightings.len(), 2);
    assert!(matches!(head.statements[..], [Statement::Current { .. }, Statement::Responsible { .. }]));
    assert_eq!((first.participants.entries.len(), first.participants.edges.len()), (3, 2));
    assert_eq!(first.attribution(), Status::StatementConfirmed);
    assert!(first.participants.is_valid());
}

#[test]
fn a_statement_that_changed_between_two_looks_stays_context() {
    let mut first = case([head("61")]);
    let next = Some(NativeIdentity::new("next"));
    let moved = Point { statement_identity: next, statement: sql("SELECT ?"), ..row("61") };
    let later = from_row(&moved, Role::HeadBlocker, LATER, Some(false));
    assert!(merged(&mut first, case([later])).is_empty());
    let statements = &first.participants.entries[0].statements;
    assert_eq!(statements.len(), 2);
    assert!(statements.iter().all(|statement| matches!(statement, Statement::Current { .. })));
    assert_eq!(first.attribution(), Status::ActorOnly);
}

#[test]
fn a_statement_that_still_runs_at_the_next_look_is_listed_once() {
    let ran = |role, at| case([seen("61", role, at, None)]);
    let still_runs = [
        (Role::Context, Role::Context, false),
        (Role::Affected, Role::Affected, true),
        (Role::Affected, Role::Context, true),
        (Role::Context, Role::Affected, true),
    ];
    for (first, later, waited) in still_runs {
        let mut known = ran(first, FIRST);
        assert!(merged(&mut known, ran(later, LATER)).is_empty());
        let session = &known.participants.entries[0];
        assert_eq!(session.sightings.len(), 2, "who looks at the times still sees both");
        let [statement] = session.statements.as_slice() else { panic!("{:?}", session.statements) };
        assert_eq!(matches!(statement, Statement::Suffered { .. }), waited, "{first:?} {later:?}");
    }
}

#[test]
fn a_head_that_waits_at_the_next_look_was_both_and_nobody_disagrees() {
    let mut first = case([head("61"), affected("75")]);
    let mut later = case([
        seen("61", Role::IntermediateBlocker, LATER, Some(true)),
        seen("90", Role::HeadBlocker, LATER, Some(false)),
    ]);
    later.connect(DerivedWaitEdge { observed_at: LATER.into(), ..edge("61", "90", 5) }).unwrap();
    assert!(merged(&mut first, later).is_empty());
    let turned = first.participants.get("61").unwrap();
    assert!(turned.is(Role::HeadBlocker) && turned.is(Role::IntermediateBlocker));
    assert_eq!((turned.sightings.len(), turned.roles.len()), (2, 2));
    assert!(first.participants.is_valid());
}

#[test]
fn two_readings_that_disagree_about_one_moment_are_both_kept_and_named() {
    let mut first = case([head("61"), affected("75")]);
    let mut state = seen("75", Role::Affected, FIRST, Some(true));
    state.sightings[0].command = Some("SELECT".into());
    assert_eq!(merged(&mut first, case([state])), ["75"]);
    assert_eq!(first.participants.get("75").unwrap().sightings.len(), 2);
    assert!(merged(&mut first, case([affected("75")])).is_empty());
}

fn page(id: &str) -> ObservedWaitResource {
    ObservedWaitResource { kind: WaitResourceKind::PageIo, native: NativeIdentity::new(id) }
}

fn sighting() -> DerivedSighting {
    DerivedSighting {
        observed_at: FIRST.into(),
        waited: Some(true),
        state: Some(DerivedSessionState::Waiting),
        native_state: Some("queued".into()),
        command: Some("UPDATE".into()),
        database: Some("shop".into()),
        elapsed_ms: Some(Counter::new(5)),
        last_request_started_ms: Some(Counter::new(5)),
        last_request_ended_ms: Some(Counter::new(5)),
        logged_in_ms: Some(Counter::new(5)),
        reserved_memory_bytes: Some(Counter::new(5)),
        held: None,
        wait: Some(DerivedSightingWait {
            wait_type: Some("LOCK".into()),
            resources: vec![page("7")],
            elapsed_ms: Some(Counter::new(5)),
        }),
        waiters: Some(CountedWaiters { at_least: 5, longest_ms: Some(Counter::new(5)) }),
        transaction: Some(DerivedTransaction {
            id: Some("40".into()),
            began: Some(DerivedTransactionStart::BeforeRequest),
            open_count: Some(1),
            age_ms: Some(Counter::new(5)),
            log_bytes: Some(Counter::new(5)),
        }),
        evidence: receipt("75"),
    }
}

fn seen_as(sighting: DerivedSighting) -> Case {
    let mut entry = affected("75");
    entry.sightings = vec![sighting];
    case([entry])
}

#[test]
fn a_reading_of_the_same_moment_fills_what_the_first_did_not_know() {
    let bare = DerivedSighting {
        waited: None,
        state: None,
        native_state: None,
        command: None,
        database: None,
        elapsed_ms: None,
        last_request_started_ms: None,
        last_request_ended_ms: None,
        logged_in_ms: None,
        reserved_memory_bytes: None,
        held: None,
        wait: None,
        waiters: None,
        transaction: None,
        evidence: DiagnosticEvidenceRef { record_id: digest(b"second row").into(), row_ordinal: 1, ..receipt("75") },
        ..sighting()
    };
    let hollow = DerivedSighting {
        wait: Some(DerivedSightingWait { wait_type: None, resources: vec![], elapsed_ms: None }),
        transaction: Some(DerivedTransaction::default()),
        ..bare.clone()
    };
    for less in [bare, hollow] {
        for (known, later) in [(less.clone(), sighting()), (sighting(), less)] {
            let receipts = [known.evidence.clone(), later.evidence.clone()];
            let mut known = seen_as(known);
            assert!(merged(&mut known, seen_as(later)).is_empty());
            let entry = &known.participants.entries[0];
            let [joined] = &entry.sightings[..] else { panic!("{:?}", entry.sightings) };
            assert_eq!(DerivedSighting { evidence: receipt("75"), ..joined.clone() }, sighting());
            assert!(receipts.iter().all(|receipt| known.participants.evidence().any(|known| known == receipt)));
        }
    }
    // One of them only looked a little later.
    let mut longer = sighting();
    longer.elapsed_ms = Some(Counter::new(9));
    longer.last_request_started_ms = Some(Counter::new(9));
    longer.last_request_ended_ms = Some(Counter::new(9));
    longer.logged_in_ms = Some(Counter::new(9));
    longer.reserved_memory_bytes = Some(Counter::new(9));
    longer.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(9));
    longer.transaction.as_mut().unwrap().age_ms = Some(Counter::new(9));
    longer.transaction.as_mut().unwrap().log_bytes = Some(Counter::new(9));
    longer.waiters = Some(CountedWaiters { at_least: 9, longest_ms: Some(Counter::new(9)) });
    let mut known = seen_as(sighting());
    assert!(merged(&mut known, seen_as(longer.clone())).is_empty());
    assert_eq!(known.participants.entries[0].sightings, [longer]);
}

#[test]
fn two_values_for_one_moment_are_a_disagreement() {
    let changes: [fn(&mut DerivedSighting); 10] = [
        |seen| seen.waited = Some(false),
        |seen| seen.state = Some(DerivedSessionState::Running),
        |seen| seen.native_state = Some("running".into()),
        |seen| seen.command = Some("SELECT".into()),
        |seen| seen.database = Some("stock".into()),
        |seen| seen.wait.as_mut().unwrap().wait_type = Some("IO".into()),
        |seen| seen.wait.as_mut().unwrap().resources = vec![page("8")],
        |seen| seen.transaction.as_mut().unwrap().id = Some("41".into()),
        |seen| seen.transaction.as_mut().unwrap().began = Some(DerivedTransactionStart::DuringRequest),
        |seen| seen.transaction.as_mut().unwrap().open_count = Some(2),
    ];
    for (at, change) in changes.into_iter().enumerate() {
        let mut other = sighting();
        change(&mut other);
        let mut known = seen_as(sighting());
        assert_eq!(merged(&mut known, seen_as(other.clone())), ["75"], "{at}");
        assert_eq!(known.participants.entries[0].sightings.len(), 2, "{at}");
        // Whoever repeats one of the two readings adds no new disagreement.
        assert!(merged(&mut known, seen_as(other.clone())).is_empty(), "{at}");
        // At another moment it may well have been different.
        let mut known = seen_as(sighting());
        let later = DerivedSighting { observed_at: LATER.into(), ..other };
        assert!(merged(&mut known, seen_as(later)).is_empty(), "{at}");
        assert_eq!(known.participants.entries[0].sightings.len(), 2, "{at}");
    }
}

#[test]
fn a_head_that_another_reading_saw_waiting_at_that_moment_is_the_head_no_longer() {
    let mut first = case([head("61"), affected("75")]);
    first.blame(job_of("61")).unwrap();
    let mut later = case([seen("61", Role::IntermediateBlocker, FIRST, Some(true)), head("90")]);
    later.connect(edge("61", "90", 5)).unwrap();
    assert_eq!(merged(&mut first, later), ["61"]);
    let turned = first.participants.get("61").unwrap();
    assert!(!turned.is(Role::HeadBlocker) && turned.is(Role::IntermediateBlocker));
    // The job was the cause only as long as its session was the head.
    assert!(first.participants.parts.is_empty());
    assert!(first.participants.is_valid());
    assert_eq!(first.attribution(), Status::ActorOnly);
}

#[test]
fn what_ran_becomes_a_candidate_without_being_listed_twice() {
    let same = |statement: Statement| {
        let mut entry = head("61");
        entry.statements = vec![statement];
        case([entry])
    };
    let statement = || head("61").statements[0].statement().clone();
    let name = NativeIdentity::new("stored-7");
    let supported = || Statement::Supported {
        statement: DerivedStatement { observed_at: None, history_name: Some(name.clone()), ..statement() },
        support: vec![DerivedReason {
            why: DerivedStatementSupport::WritesBlockedObject,
            relations: vec![look(FIRST)],
        }],
    };
    for (known, later) in [(case([head("61")]), same(supported())), (same(supported()), case([head("61")]))] {
        let mut known = known;
        merged(&mut known, later);
        let [Statement::Supported { statement, .. }] = &known.participants.entries[0].statements[..] else {
            panic!("{:?}", known.participants.entries[0].statements)
        };
        assert_eq!((statement.observed_at.as_deref(), &statement.history_name), (Some(FIRST), &Some(name.clone())));
    }
    // What waited and what may be responsible are two things, even for one statement.
    let mut suffered = case([affected("61")]);
    let mut blocker = seen("61", Role::IntermediateBlocker, FIRST, Some(true));
    blocker.statements = vec![supported()];
    merged(&mut suffered, case([blocker]));
    assert_eq!(suffered.participants.entries[0].statements.len(), 2);
}

fn code(content: CodeContent) -> RequestCode {
    RequestCode { identity: CodeIdentity::new(NativeIdentity::new("batch-61")), content, phase: CodePhase::Unknown }
}

fn in_code_with(code: RequestCode) -> Case {
    let row = Point {
        code: Some(code),
        statement_identity: None,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        ..row("61")
    };
    case([from_row(&row, Role::HeadBlocker, FIRST, Some(false))])
}

fn in_code(content: CodeContent) -> Case {
    in_code_with(code(content))
}

#[test]
fn a_later_reading_of_the_same_code_adds_its_text_or_its_name() {
    let unread =
        || CodeContent::Batch { text: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected } };
    let batch = || CodeContent::Batch { text: sql("SELECT ?") };
    let module = |name: Option<&str>| CodeContent::module(NativeIdentity::new("42"), name.map(Into::into), None);
    let content = |case: &Case| {
        let statements = &case.participants.entries[0].statements;
        assert_eq!(statements.len(), 1, "{statements:?}");
        statements[0].statement().code.clone().unwrap().content
    };
    for (less, more) in [
        (CodeContent::Unknown, unread()),
        (CodeContent::Unknown, module(None)),
        (unread(), batch()),
        (module(None), module(Some("load"))),
    ] {
        for (known, later) in [(less.clone(), more.clone()), (more.clone(), less)] {
            let mut known = in_code(known);
            assert!(merged(&mut known, in_code(later)).is_empty());
            assert_eq!(content(&known), more);
        }
    }
    // Why no statement was named stays known, whichever reading said it.
    let compiling = |content| RequestCode { phase: CodePhase::Compiling, ..code(content) };
    for (one, other) in [(compiling(unread()), code(batch())), (compiling(batch()), code(unread()))] {
        for (known, later) in [(one.clone(), other.clone()), (other, one)] {
            let mut known = in_code_with(known);
            merged(&mut known, in_code_with(later));
            let statement = known.participants.entries[0].statements[0].statement();
            assert_eq!(statement.code, Some(compiling(batch())));
        }
    }
    // Another text for the same handle, or another handle, is something else.
    let mut known = in_code(batch());
    merged(&mut known, in_code(CodeContent::Batch { text: sql("DELETE") }));
    assert_eq!(known.participants.entries[0].statements.len(), 2);
    let identity = CodeIdentity::new(NativeIdentity::new("batch-62"));
    merged(&mut known, in_code_with(RequestCode { identity, ..code(batch()) }));
    assert_eq!(known.participants.entries[0].statements.len(), 3);
}

#[test]
fn another_generation_request_or_server_is_another_participant() {
    let known = head("61");
    let other = |change: fn(&mut ActivityKey)| {
        let mut key = row("61").key;
        change(&mut key);
        head_of(key)
    };
    let count = |entry: DerivedParticipant| case([known.clone(), entry]).participants.entries.len();
    assert_eq!(count(other(|_| {})), 1);
    assert_eq!(count(other(|key| key.session.generation = "g2".into())), 2);
    assert_eq!(count(other(|key| key.request.as_mut().unwrap().id = "2".into())), 2);
    assert_eq!(count(other(|key| key.request = None)), 1);
    // Whoever was also read for the whole server is still one session. Two servers have two.
    let on = |member: &[u8]| {
        let member_id = digest(member);
        let actor = DerivedActor::Shared { member_id, member_kind: SharedResourceKind::Instance, key: row("61").key };
        let mut entry = head("61");
        entry.actor = Some(actor);
        entry
    };
    for order in [[on(b"member"), known.clone()], [known.clone(), on(b"member")]] {
        let joined = case(order).participants.entries;
        assert!(matches!(joined.as_slice(), [one] if matches!(one.actor, Some(DerivedActor::Shared { .. }))));
    }
    assert_eq!(case([on(b"member"), on(b"another")]).participants.entries.len(), 2);

    let two = case([known, other(|key| key.request.as_mut().unwrap().id = "2".into())]);
    assert_eq!(two.participants.entries.iter().map(DerivedParticipant::id).collect::<Vec<_>>(), ["61", "61/2"]);
    // Named without a request it can be either of them.
    let mut unclear = two.clone();
    assert_eq!(unclear.add(other(|key| key.request = None)).unwrap(), "61#2");
}

#[test]
fn an_idle_session_is_the_same_only_with_the_same_transaction() {
    let idle = |transaction: Option<&str>| {
        let mut entry = head("61");
        let key = ActivityKey { request: None, transaction: transaction.map(Into::into), ..row("61").key };
        entry.actor = Some(DerivedActor::Activity(key));
        entry
    };
    assert_eq!(case([idle(Some("t1")), idle(Some("t2"))]).participants.entries.len(), 2);
    assert_eq!(case([idle(Some("t1")), idle(None)]).participants.entries.len(), 1);
}

#[test]
fn a_statement_keeps_the_strongest_match_and_every_reason() {
    let found = |history| supported_by("s", DerivedStatementSupport::WritesBlockedObject, Some(history));
    let queries = || vec![query("41"), query("42")];
    let family = DerivedHistoryMatch::Family { queries: queries(), omitted_queries: 0, evidence: vec![receipt("3")] };
    let mut known = case([with(head("61"), found(family))]);
    let later = Some(exact("41", "7", DerivedPlanLink::Historical));
    let later = supported_by("s", DerivedStatementSupport::HeldScarceResource, later);
    merged(&mut known, case([with(head("61").holding(DerivedHolding::NotMeasured), later)]));
    merged(&mut known, case([with(head("61"), found(exact("41", "7", DerivedPlanLink::Running)))]));
    merged(&mut known, case([with(head("61"), found(exact("41", "7", DerivedPlanLink::Historical)))]));
    let weaker =
        DerivedHistoryMatch::Ambiguous { queries: queries(), omitted_queries: 0, evidence: vec![receipt("4")] };
    merged(&mut known, case([with(head("61"), found(weaker))]));
    let [_, Statement::Supported { statement, support }] = &known.participants.entries[0].statements[..] else {
        panic!("{:?}", known.participants.entries[0].statements)
    };
    assert_eq!(support.len(), 2);
    assert_eq!(statement.history, Some(exact("41", "7", DerivedPlanLink::Running)));

    // Another query is another answer, and neither replaces the other.
    merged(&mut known, case([with(head("61"), found(exact("42", "8", DerivedPlanLink::Historical)))]));
    assert_eq!(known.participants.entries[0].statements.len(), 3);
}

#[test]
fn a_text_that_was_read_for_this_case_takes_the_place_of_the_same_one_from_before() {
    let ran = |text: Option<&str>, is_earlier: bool| {
        let sql = text.map_or(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }, sql);
        let mut statement = DerivedStatement { identity: Some(native("s")), ..DerivedStatement::new(sql) };
        let capture = receipt("61").capture_ref();
        statement.text_from = is_earlier.then(|| DerivedEarlierText { read_at: FIRST.into(), capture });
        case([with(affected("61"), Statement::Suffered { statement })])
    };
    let text = Some("SELECT 1");
    let (own, earlier, none) = (ran(text, false), ran(text, true), ran(None, false));
    for [first, second, kept] in [
        [&own, &earlier, &own],
        [&earlier, &own, &own],
        [&none, &earlier, &earlier],
        [&earlier, &none, &earlier],
        [&none, &own, &own],
    ] {
        let mut known = first.clone();
        merged(&mut known, second.clone());
        let shown = |case: &Case| {
            let [entry] = case.participants.entries.as_slice() else { panic!("one participant") };
            let [_, statement] = entry.statements.as_slice() else { panic!("{:?}", entry.statements) };
            let statement = statement.statement();
            (statement.sql.clone(), statement.text_from.clone())
        };
        assert_eq!(shown(&known), shown(kept));
    }
}

/// Nobody can tell from their beginnings whether two long batches are the same one.
#[test]
fn two_batches_that_begin_in_the_same_way_stay_two_unless_the_hash_joins_them() {
    let ran = |text: &DefinitionPayload, hash: Option<&str>, at: &str| {
        let unread = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        let statement = DerivedStatement {
            code: RequestCode::sent(text.clone()),
            query_hash: hash.map(Into::into),
            observed_at: Some(at.into()),
            ..DerivedStatement::new(unread)
        };
        case([with(head("61"), Statement::Current { statement })])
    };
    let count = |text: &DefinitionPayload, hash| {
        let mut known = ran(text, hash, FIRST);
        merged(&mut known, ran(text, hash, LATER));
        known.participants.entries[0].statements.len()
    };
    let whole = sql("EXECUTE close_shop ?");
    let beginning = whole.clone().with_cut(true);
    let one = count(&whole, None);
    assert_eq!((count(&beginning, None), count(&beginning, Some("5F"))), (one + 1, one));
}

/// The texts that stay in the case if each reading of the session names a statement with its ID and its text.
fn texts_of(readings: &[(&str, &DefinitionPayload)]) -> Vec<DefinitionPayload> {
    let mut known = case([affected("61")]);
    for (id, sql) in readings {
        let statement = DerivedStatement { identity: Some(native(id)), ..DerivedStatement::new((*sql).clone()) };
        merged(&mut known, case([with(affected("61"), Statement::Suffered { statement })]));
    }
    let [entry] = known.participants.entries.as_slice() else { panic!("one participant") };
    entry.statements[1..].iter().map(|statement| statement.statement().sql.clone()).collect()
}

#[test]
fn a_cut_text_belongs_to_the_statement_with_its_id_and_gives_way_to_the_one_that_shows_more() {
    let whole = sql("INSERT INTO a VALUES (?), (?), (?)");
    // Short values leave room for more of the same statement.
    let cut = sql("INSERT INTO a VALUES (?").with_cut(true);
    let longer = sql("INSERT INTO a VALUES (?), (?").with_cut(true);
    for (known, later, kept) in [
        (&cut, &whole, &whole),
        (&whole, &cut, &whole),
        (&cut, &longer, &longer),
        (&longer, &cut, &longer),
        (&cut, &cut, &cut),
    ] {
        assert_eq!(texts_of(&[("s", known), ("s", later)]), std::slice::from_ref(kept));
    }
    let two = [cut.clone(), cut.clone()];
    assert_eq!(texts_of(&[("s", &cut), ("another", &cut)]), two, "the same beginning isn't the same statement");
}

/// A deadlock has no other name for its statements. Read again after the query history was, each is still one.
#[test]
fn a_statement_with_only_its_hash_is_listed_once_and_another_hash_is_another_statement() {
    let ran = |hash: Option<&str>, text: DefinitionPayload, history| {
        let query_hash = hash.map(Into::into);
        with(
            head("61"),
            Statement::Current { statement: DerivedStatement { query_hash, history, ..DerivedStatement::new(text) } },
        )
    };
    let count = |known: DerivedParticipant, later: DerivedParticipant| {
        let mut case = case([known]);
        merged(&mut case, self::case([later]));
        case.participants.entries[0].statements.len()
    };
    let whole = sql(&"DELETE FROM a ".repeat(200));
    let cut = beginning(whole.whole_text().unwrap());
    let found = Some(DerivedHistoryMatch::Family {
        queries: vec![query("41")],
        omitted_queries: 0,
        evidence: vec![receipt("9")],
    });
    let alone = count(ran(Some("5F"), cut.clone(), None), ran(Some("5F"), cut.clone(), None));
    assert_eq!(count(ran(Some("5F"), whole.clone(), found.clone()), ran(Some("5F"), cut.clone(), None)), alone);
    assert_eq!(count(ran(Some("5F"), whole.clone(), found.clone()), ran(Some("60"), whole.clone(), None)), alone + 1);
    assert_eq!(count(ran(None, whole.clone(), found), ran(None, whole, None)), alone + 1, "nothing names it");
}

#[test]
fn two_texts_that_differ_in_what_both_show_stay_although_one_or_both_are_cut() {
    let beginning = sql("UPDATE a SET").with_cut(true);
    let (one, other) = (sql("UPDATE a SET b = ?, c").with_cut(true), sql("UPDATE a SET d = ?, c").with_cut(true));
    let (whole, short) = (sql("UPDATE a SET d = ?, c = ?"), sql("UPDATE a"));
    for (known, later) in [(&one, &other), (&one, &whole), (&whole, &one), (&one, &short), (&whole, &short)] {
        assert_eq!(texts_of(&[("s", known), ("s", later)]), [known.clone(), later.clone()]);
    }
    // What the two have in common doesn't join them, whenever it was read.
    for readings in [[&beginning, &one, &other], [&one, &beginning, &other], [&one, &other, &beginning]] {
        assert_eq!(texts_of(&readings.map(|text| ("s", text))), [one.clone(), other.clone()]);
    }
}

fn narrowed(mut entry: DerivedParticipant, ids: &[&str], checked: u32) -> DerivedParticipant {
    let known = |id: &&str| DerivedStatement { identity: Some(native(id)), ..DerivedStatement::new(sql("UPDATE a")) };
    entry.narrowed.push(DerivedNarrowing {
        object: "orders".into(),
        statements: ids.iter().map(known).collect(),
        checked,
        shown_by: None,
        relations: vec![look(FIRST)],
        evidence: vec![receipt("5")],
    });
    entry
}

#[test]
fn one_or_a_few_statements_by_their_text_are_more_than_a_candidate_and_never_confirmed() {
    for ids in [&["a"][..], &["a", "b"]] {
        let few = narrowed(head("61"), ids, 4);
        assert_eq!(case([few.clone()]).attribution(), Status::Narrowed);
        assert_eq!(case([with(few.clone(), supported("a"))]).attribution(), Status::Narrowed);
        let proven = with(few, responsible(native("a"), OWN_TRANSACTION));
        assert_eq!(case([proven]).attribution(), Status::StatementConfirmed);
        assert_eq!(case([narrowed(seen("61", Role::Holder, FIRST, None), ids, 4)]).attribution(), Status::Narrowed);
        // Behind it the chain goes on, so it explains only the wait right behind it.
        let middle = narrowed(seen("70", Role::IntermediateBlocker, FIRST, Some(true)), ids, 4);
        assert_eq!(case([middle, head("61")]).attribution(), Status::ActorOnly);
        for role in [Role::Affected, Role::Context, Role::Contributor, Role::LastKnownBlocker] {
            assert!(Case::default().add(narrowed(seen("61", role, FIRST, None), ids, 4)).is_err(), "{role:?}");
        }
    }
}

#[test]
fn the_same_few_statements_are_listed_once_with_the_larger_search() {
    let few = |ids: &[&str], checked| case([narrowed(head("61"), ids, checked)]);
    let mut known = few(&["a", "b"], 4);
    merged(&mut known, few(&["a", "b"], 6));
    merged(&mut known, few(&["a", "b"], 5));
    let listed = &known.participants.entries[0].narrowed;
    assert_eq!(listed.iter().map(|narrowing| narrowing.checked).collect::<Vec<_>>(), [6]);
    let mut shown = narrowed(head("61"), &["a", "b"], 6);
    shown.narrowed[0].shown_by = Some(DerivedLockBasis::ConcludedFromTransaction);
    merged(&mut known, case([shown]));
    merged(&mut known, few(&["a", "b"], 6));
    let [listed] = &known.participants.entries[0].narrowed[..] else { panic!("it is listed once") };
    assert_eq!(listed.shown_by, Some(DerivedLockBasis::ConcludedFromTransaction));
    let mut listed_lock = narrowed(head("61"), &["a", "b"], 6);
    listed_lock.narrowed[0].shown_by = Some(DerivedLockBasis::ServerListed);
    merged(&mut known, case([listed_lock]));
    assert_eq!(known.participants.entries[0].narrowed[0].shown_by, Some(DerivedLockBasis::ServerListed));
    merged(&mut known, few(&["a", "c"], 6));
    assert_eq!(known.participants.entries[0].narrowed.len(), 2);
}

/// What shows the few at one moment says nothing about the next one, and the answer names the time of each proof.
#[test]
fn a_few_statements_with_a_better_proof_stand_alone_if_it_is_for_other_times() {
    let few = |times: &[&str], shown_by| {
        let mut entry = narrowed(head("61"), &["a", "b"], 6);
        entry.narrowed[0].relations = times.iter().map(|at| look(at)).collect();
        entry.narrowed[0].shown_by = shown_by;
        case([entry])
    };
    let better = Some(DerivedLockBasis::ServerListed);
    for (known, later, listed) in
        [(&[FIRST, LATER][..], &[FIRST, LATER][..], 1), (&[FIRST, LATER], &[FIRST], 2), (&[FIRST], &[FIRST, LATER], 2)]
    {
        let mut joined = few(known, None);
        merged(&mut joined, few(later, better));
        assert_eq!(joined.participants.entries[0].narrowed.len(), listed, "{known:?} and {later:?}");
    }
}

#[test]
fn a_lock_shown_in_two_ways_is_one_proof_and_the_servers_list_counts() {
    use DerivedLockBasis::{ConcludedFromTransaction, ServerListed};
    let proof = |basis| DerivedStatementProof::StatementTransaction { basis };
    let shown = |basis| case([with(head("61"), responsible(native("s"), proof(basis)))]);
    for (first, second, both) in [
        (ServerListed, ServerListed, ServerListed),
        (ServerListed, ConcludedFromTransaction, ServerListed),
        (ConcludedFromTransaction, ServerListed, ServerListed),
        (ConcludedFromTransaction, ConcludedFromTransaction, ConcludedFromTransaction),
    ] {
        let mut known = shown(first);
        merged(&mut known, shown(second));
        let proofs: Vec<_> = known.participants.entries[0]
            .statements
            .iter()
            .filter_map(|statement| match statement {
                Statement::Responsible { statement } => Some(statement.proof().clone()),
                _ => None,
            })
            .collect();
        assert_eq!(proofs, [proof(both)], "{first:?} and {second:?}");
    }
    // Another kind of proof says something else, so both stay.
    let mut known = shown(ServerListed);
    merged(&mut known, case([with(head("61"), responsible(native("s"), DerivedStatementProof::RunningTask))]));
    let is_proof = |statement: &&Statement| matches!(statement, Statement::Responsible { .. });
    assert_eq!(known.participants.entries[0].statements.iter().filter(is_proof).count(), 2);
}

#[test]
fn a_reason_for_a_missing_proof_goes_when_the_proof_arrives() {
    let failed = |reason| case([head("61").unproven_because(reason)]);
    let first = |reason| vec![DerivedUnprovenAt { reason, when: vec![DerivedWhen::look(FIRST)] }];
    let gaps = |case: &Case| case.participants.entries[0].unproven.clone();
    let mut known = failed(DerivedUnproven::StatementChanged);
    assert_eq!(known.attribution(), Status::ActorOnly);
    merged(&mut known, case([head("61")]));
    assert_eq!(gaps(&known), first(DerivedUnproven::StatementChanged));
    merged(&mut known, failed(DerivedUnproven::EarlierStatements));
    assert_eq!(gaps(&known), first(DerivedUnproven::EarlierStatements));
    // What it used says nothing about a lock.
    let mut worked = head("61");
    worked.roles[0].roles.insert(Role::Contributor);
    let work = responsible(native("w"), DerivedStatementProof::MeasuredWork);
    merged(&mut known, case([with(worked, work)]));
    assert_eq!(gaps(&known), first(DerivedUnproven::EarlierStatements));
    // A proof for another look leaves the question about this one open.
    let elsewhere = proven_for(look(LATER), native("s"), OWN_TRANSACTION);
    merged(&mut known, case([with(seen("61", Role::HeadBlocker, LATER, Some(false)), elsewhere)]));
    assert_eq!(gaps(&known), first(DerivedUnproven::EarlierStatements));
    let proof = responsible(native("s"), OWN_TRANSACTION);
    merged(&mut known, case([with(head("61"), proof)]));
    assert!(gaps(&known).is_empty());
    merged(&mut known, failed(DerivedUnproven::Ended));
    assert!(gaps(&known).is_empty());
}

/// The answer gives each reason once, with all the times at which it kept the proof from being found.
#[test]
fn one_reason_at_two_looks_is_one_gap_with_both_times() {
    let failed = |at, reason| case([seen("61", Role::HeadBlocker, at, Some(false)).unproven_because(reason)]);
    let times = |case: &Case| {
        let gaps = &case.participants.entries[0].unproven;
        gaps.iter().map(|gap| (gap.reason.clone(), gap.when.len())).collect::<Vec<_>>()
    };
    let mut known = failed(FIRST, DerivedUnproven::Ended);
    merged(&mut known, failed(LATER, DerivedUnproven::Ended));
    assert_eq!(times(&known), [(DerivedUnproven::Ended, 2)]);
    let mut known = failed(FIRST, DerivedUnproven::Ended);
    merged(&mut known, failed(LATER, DerivedUnproven::StatementChanged));
    assert_eq!(times(&known), [(DerivedUnproven::Ended, 1), (DerivedUnproven::StatementChanged, 1)]);
}

/// One head with a direct waiter that waited longest, and many others behind one session in between.
fn crowd(waiters: usize) -> Case {
    let mut crowd = Case::default();
    for at in 0..waiters {
        crowd.add(affected(&(1000 + at).to_string())).unwrap();
    }
    crowd.add(seen("70", Role::IntermediateBlocker, FIRST, Some(true))).unwrap();
    crowd.add(head("61")).unwrap();
    for at in 0..waiters {
        crowd.connect(edge(&(1000 + at).to_string(), "70", 100_000 + at as u64)).unwrap();
    }
    crowd.connect(edge("70", "61", 50)).unwrap();
    crowd
}

#[test]
fn a_crowd_is_cut_to_32_and_keeps_the_way_from_the_head_to_who_waited_longest() {
    let mut exact = crowd(30);
    assert!(exact.limit().is_empty());
    assert_eq!((exact.participants.entries.len(), exact.participants.omitted_entries), (32, 0));
    assert!(exact.participants.is_valid());

    let mut large = crowd(100);
    assert!(!large.participants.is_valid());
    let [said] = &large.limit()[..] else { panic!("only that the case is larger") };
    let said = said.render();
    assert!(said.contains("70") && large.participants.is_valid(), "{said}");
    assert_eq!((large.participants.entries.len(), large.participants.edges.len()), (32, 31));
    let first =
        |case: &Case| case.participants.entries[..4].iter().map(|entry| entry.id().to_owned()).collect::<Vec<_>>();
    assert_eq!(first(&large), ["1099", "61", "70", "1098"], "who matters most comes first");
    assert_eq!(first(&exact), ["1029", "61", "70", "1028"], "also if nothing has to go");
    assert_eq!(large.participants.edges[1].waiter, "70");
    assert_eq!((large.participants.omitted_entries, large.participants.omitted_edges), (70, 70));
    for kept in ["61", "70", "1099", "1070"] {
        assert!(large.participants.get(kept).is_some(), "{kept}");
    }
    assert!(large.participants.get("1069").is_none());
    assert_eq!(large.attribution(), Status::ActorOnly);
    let first = large.clone();
    large.limit();
    assert_eq!(large, first);
}

#[test]
fn edges_are_cut_to_64_and_the_way_to_the_head_stays() {
    let waits = |edges: u64| {
        let mut case = crowd(1);
        for at in 0..edges - 2 {
            let resource = Some(DerivedWaitResource::Identified { resource: page(&at.to_string()) });
            case.connect(DerivedWaitEdge { resource, observed_at: LATER.into(), ..edge("1000", "70", 1) }).unwrap();
        }
        assert_eq!(case.participants.edges.len() as u64, edges);
        case
    };
    let mut full = waits(64);
    assert!(full.limit().is_empty());
    let mut more = waits(65);
    assert!(!more.participants.is_valid());
    assert!(!more.limit().is_empty());
    assert_eq!((more.participants.edges.len(), more.participants.omitted_edges), (64, 1));
    assert!(more.participants.edges.iter().any(|edge| edge.waiter == "70"));
}

#[test]
fn shared_waits_are_cut_to_16_and_the_largest_stay() {
    let mut case = Case::default();
    for waiters in 1..=17 {
        let by_type = vec![DerivedWaitCount { wait_type: "shared".into(), waiters }];
        case.share(DerivedSharedWait {
            observed_at: FIRST.into(),
            waited_for: Contended::Resource(page(&waiters.to_string())),
            object: None,
            object_seen_at: None,
            object_kind: None,
            being_changed: None,
            by_type,
            longest_ms: None,
            evidence: vec![receipt("75")],
        })
        .unwrap();
    }
    assert!(!case.participants.is_valid());
    assert!(!case.limit().is_empty());
    assert!(case.participants.is_valid());
    assert_eq!(case.participants.shared_waits.len(), 16);
    assert_eq!(case.participants.shared_waits[0].waited_for, Contended::Resource(page("17")));
    assert!(case.participants.shared_waits.iter().all(|wait| wait.waited_for != Contended::Resource(page("1"))));
}

/// The first 1,024 bytes, which say that they aren't all.
fn beginning(text: &str) -> DefinitionPayload {
    sql(&text[..1_024]).with_cut(true)
}

#[test]
fn long_statements_are_cut_before_anyone_is_left_out() {
    let long = |session: &str, role, waited| {
        from_row(&Point { statement: sql(&"x".repeat(60_000)), ..row(session) }, role, FIRST, Some(waited))
    };
    let mut proven = head("61");
    let statement = DerivedStatement::new(sql(&"y".repeat(60_000)));
    let proof = DerivedStatementProof::RunningTask;
    let (relations, evidence) = (vec![look(FIRST)], vec![receipt("61")]);
    let statement = ResponsibleStatement::new(native("s"), statement, relations, proof, evidence).unwrap();
    proven.statements = vec![Statement::Responsible { statement }];
    let mut case = case([long("80", Role::Context, false), long("75", Role::Affected, true), proven]);
    assert!(!case.participants.is_valid());
    assert_eq!(case.limit(), [message!("view.synthesis.limit.texts")]);
    assert!(case.participants.is_valid());
    let sql = |id: &str| case.participants.get(id).unwrap().statements[0].statement().sql.clone();
    assert_eq!(sql("80"), beginning(&"x".repeat(60_000)));
    assert!(sql("61").whole_text().is_some() && sql("75").whole_text().is_some());
    assert_eq!(case.participants.entries.len(), 3);
}

#[test]
fn a_text_that_is_too_long_shows_its_beginning_and_costs_nobody_the_case() {
    let texts = |case: &Case| {
        let mut entries = case.participants.entries.clone();
        entries.iter_mut().flat_map(DerivedParticipant::texts_mut).map(|text| text.clone()).collect::<Vec<_>>()
    };
    for (length, stays) in [(65_536, true), (65_537, false)] {
        let text = sql(&"x".repeat(length));
        let ran = Point { statement: text.clone(), ..row("61") };
        let (proof, evidence) = (DerivedStatementProof::RunningTask, vec![receipt("61")]);
        let statement = DerivedStatement::new(text.clone());
        let statement = ResponsibleStatement::new(native("s"), statement, vec![look(FIRST)], proof, evidence).unwrap();
        let mut possible = narrowed(head("61"), &["a"], 4);
        possible.narrowed[0].statements[0].sql = text.clone();
        for mut case in [
            case([from_row(&ran, Role::Affected, FIRST, Some(true))]),
            case([with(head("61"), Statement::Responsible { statement })]),
            case([possible]),
            in_code(CodeContent::Batch { text: text.clone() }),
        ] {
            assert!(texts(&case).contains(&text));
            assert_eq!(case.limit().is_empty(), stays, "the answer says that a text is cut");
            let cut = beginning(&"x".repeat(length));
            assert_eq!((texts(&case).contains(&text), texts(&case).contains(&cut)), (stays, !stays));
            assert!(case.participants.is_valid());
        }
    }
    // What nobody could read keeps its own reason.
    let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Encrypted };
    let mut unread = case([from_row(&Point { statement: missing.clone(), ..row("61") }, Role::Affected, FIRST, None)]);
    unread.limit();
    assert_eq!(texts(&unread), [missing]);
}

#[test]
fn what_a_blocker_runs_now_goes_before_the_few_statements_that_can_have_the_lock() {
    let mut entry =
        from_row(&Point { statement: sql(&"x".repeat(60_000)), ..row("61") }, Role::HeadBlocker, FIRST, Some(false));
    entry = narrowed(entry, &["a", "b"], 2);
    for statement in &mut entry.narrowed[0].statements {
        statement.sql = sql(&"y".repeat(60_001));
    }
    let mut case = case([entry]);
    assert!(!case.participants.is_valid());
    assert_eq!(case.limit(), [message!("view.synthesis.limit.texts")]);
    assert!(case.participants.is_valid());
    let entry = &case.participants.entries[0];
    assert_eq!(entry.statements[0].statement().sql, beginning(&"x".repeat(60_000)));
    assert!(entry.narrowed[0].statements.iter().all(|statement| statement.sql.whole_text().is_some()));
}

/// The beginnings go too if there are so many that they would cost somebody the place. Who is responsible keeps it.
#[test]
fn even_the_beginning_of_a_text_goes_before_somebody_who_took_part() {
    let ran = |number: u32| {
        let text = sql(&format!("{number}{}", "x".repeat(2_000)));
        let identity = Some(native(&number.to_string()));
        Statement::Current { statement: DerivedStatement { identity, ..DerivedStatement::new(text) } }
    };
    let mut case = case((100..130).map(|session| {
        let mut entry = head(&session.to_string());
        entry.statements = (1..=4).map(ran).collect();
        entry
    }));
    assert_eq!(case.limit(), [message!("view.synthesis.limit.texts")]);
    assert!(case.participants.is_valid());
    assert_eq!(case.participants.entries.len(), 30);
    let gone = DefinitionPayload::Unavailable { reason: PayloadUnavailable::KeptInOriginal };
    let texts: Vec<_> = case.participants.entries.iter_mut().flat_map(DerivedParticipant::texts_mut).collect();
    assert!(texts.iter().any(|sql| **sql == gone) && texts.iter().any(|sql| sql.is_cut()));
}

#[test]
fn who_waited_longest_stays_even_if_nobody_knows_for_whom() {
    let waited = |at: u64| {
        let mut entry = affected(&(1000 + at).to_string());
        let elapsed_ms = Some(Counter::new(at));
        entry.sightings[0].wait = Some(DerivedSightingWait { wait_type: None, resources: vec![], elapsed_ms });
        entry
    };
    let judged = case((0..40).map(waited)).judge(ANYBODY);
    assert_eq!((judged.participants.entries.len(), judged.participants.omitted_entries), (32, 8));
    assert!(judged.participants.get("1039").is_some() && judged.participants.get("1007").is_none());
    assert_eq!(judged.verdict.status, Status::Unestablished);
    let [said] = &judged.limitations[..] else { panic!("{:?}", judged.limitations) };
    assert!(said.render().contains('8'), "{}", said.render());
}

#[test]
fn a_judged_case_says_whom_its_readings_disagree_about_and_can_carry_its_status() {
    let mut first = case([head("61"), affected("75")]);
    let agreed = first.clone().judge(ANYBODY);
    assert_eq!((agreed.verdict.status, agreed.limitations.len()), (Status::ActorOnly, 0));
    first.merge(case([seen("61", Role::IntermediateBlocker, FIRST, Some(true))]).participants).unwrap();
    let judged = first.judge(ANYBODY);
    let [said] = &judged.limitations[..] else { panic!("{:?}", judged.limitations) };
    assert!(said.render().contains("about 61."), "{}", said.render());
    assert!(judged.participants.allows(judged.verdict.status) && judged.participants.is_valid());
}

/// Every answer of a case adds what it says and whom it saw. The verdict comes from all of them together.
#[test]
fn an_explanation_joins_the_words_and_the_participants_of_its_answers() {
    let say = |text: &str| ReportText::display_only(text).message();
    let answer = |words: &str, kind, taken: Case| IncidentExplanation {
        victim_summary: Some(say(&format!("Who {words}"))),
        claims: vec![(kind, say(&format!("Why {words}")))],
        action: Some(say(&format!("Do {words}"))),
        verify: Some(say(&format!("Check {words}"))),
        limitations: vec![say("Shared limit"), say(&format!("Limit {words}"))],
        context_evidence: Vec::new(),
        participants: taken.participants,
        shares: Vec::new(),
        over_day: Vec::new(),
        doubts: Vec::new(),
        machines: None,
    };
    let mut told = CaseExplanation::default();
    assert!(!told.has_claims());
    told.add(answer("first", Claim::Hypothesis, case([affected("75")]))).unwrap();
    assert!(told.has_claims());
    assert_eq!(told.clone().judge(ANYBODY).verdict.status, Status::Unestablished);
    told.add(answer("second", Claim::Supports, case([head("61"), affected("75")]))).unwrap();
    told.claim(Claim::Observed, say("Seen at last"));
    told.claim(Claim::Observed, say("Seen at last"));
    told.add_limitation(say("Shared limit"));
    let JudgedExplanation { explanation, verdict } = told.judge(ANYBODY);
    assert_eq!(verdict.status, Status::ActorOnly);
    let ids: Vec<_> = explanation.participants.entries.iter().map(DerivedParticipant::id).collect();
    assert_eq!(ids, ["75", "61"], "one session in two answers is one participant");
    for (text, words) in
        [(&explanation.victim_summary, "Who"), (&explanation.action, "Do"), (&explanation.verify, "Check")]
    {
        let text = text.as_ref().unwrap().render();
        let places = ["first", "second"].map(|answer| text.find(&format!("{words} {answer}")));
        assert!(places[0].is_some() && places[0] < places[1], "{text}");
    }
    let claims: Vec<_> = explanation.claims.iter().map(|(kind, said)| (*kind, said.render())).collect();
    let expected =
        [(Claim::Observed, "Seen at last"), (Claim::Supports, "Why second"), (Claim::Hypothesis, "Why first")];
    assert_eq!(claims, expected.map(|(kind, said)| (kind, said.to_owned())), "what was seen comes first");
    let limits: Vec<_> = explanation.limitations.iter().map(Message::render).collect();
    assert_eq!(limits, ["Shared limit", "Limit first", "Limit second"]);
}

/// Whatever somebody thinks could be the cause, the verdict rests on who was seen.
#[test]
fn a_hypothesis_changes_neither_the_status_nor_the_confidence_nor_the_score() {
    let say = |text: &str| ReportText::display_only(text).message();
    let taken =
        || IncidentExplanation { participants: case([head("61"), affected("75")]).participants, ..Default::default() };
    let mut plain = CaseExplanation::default();
    plain.add(taken()).unwrap();
    let mut guessed = plain.clone();
    guessed.claim(Claim::Hypothesis, say("The lock could have grown to the whole table"));
    guessed.claim(Claim::Supports, say("Its plan writes to the table"));
    assert_eq!(guessed.judge(ANYBODY).verdict, plain.judge(ANYBODY).verdict);
}

#[test]
fn an_explanation_carries_the_limits_of_its_case() {
    let mut told = CaseExplanation::default();
    let many = (0..MAX_PARTICIPANTS + 3).map(|id| affected(&(100 + id).to_string()));
    let mut participants = DerivedParticipants::default();
    many.for_each(|entry| drop(participants.add(entry).unwrap()));
    told.add(IncidentExplanation { participants, ..Default::default() }).unwrap();
    let judged = told.judge(ANYBODY).explanation;
    assert_eq!(judged.participants.entries.len(), MAX_PARTICIPANTS);
    assert_eq!((judged.participants.omitted_entries, judged.limitations.len()), (3, 1));
}
