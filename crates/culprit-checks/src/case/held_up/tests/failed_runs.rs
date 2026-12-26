//! A statement didn't get a lock, and the server's own error says so. Who held it, only another incident can show.
use super::super::of_failed_runs;
use crate::{
    blocking::{
        SeenAt,
        made_up_engine::{ENGINE, Point, event_receipt, index, receipt, request, session_owner, waits_on},
        taking_part,
    },
    case::{Case, CaseExplanation, DerivedActor, Status, who},
    test_grammar::DOUBLE_GRAMMAR,
};
use culprit_check_kit::sections::failures::{LockFailure, RecordedFailure};
use culprit_model::{
    derived_diagnosis::DerivedParticipantRole as Role,
    message,
    plan::{DefinitionPayload, deadlock::Deadlock},
};
use culprit_protocol::{
    activity::ActivityWaitOwner,
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{DerivedParticipant, DerivedParticipants, DerivedStatement, DerivedWhen},
    },
};

const FAILED_AT: &str = "2026-11-13T10:05:00Z";
/// Ten seconds before.
const JUST_BEFORE: &str = "2026-11-13T10:04:50Z";

fn sql(text: &str) -> DefinitionPayload {
    DefinitionPayload::from_redacted_text(text.into())
}

/// Session 60 waits for a lock that `blocker` has.
fn waiting_for(blocker: &str) -> Point {
    let mut waiter = request("60");
    waits_on(&mut waiter, vec![session_owner(&request::<std::convert::Infallible>(blocker))]);
    waiter.wait.as_mut().unwrap().native_type = Some("CUSTOM_LOCK".into());
    waiter
}

/// What an incident shows if one look saw these sessions. The first one waits.
fn look(at: &str, rows: &[Point]) -> DerivedParticipants {
    let index = index(rows);
    let receipts: Vec<_> = rows.iter().map(receipt).collect();
    let receipts = rows.iter().zip(&receipts).map(|(row, receipt)| (row.key.clone(), receipt)).collect();
    taking_part(&SeenAt::new(&index, &receipts, at, true), &rows[0].key, None, &ENGINE).unwrap()
}

fn incident(at: &str, blocker: &str) -> DerivedParticipants {
    look(at, &[waiting_for(blocker), request(blocker)])
}

/// One incident that goes on for all of these looks.
fn together(looks: impl IntoIterator<Item = DerivedParticipants>) -> DerivedParticipants {
    let mut case = Case::default();
    looks.into_iter().for_each(|look| case.merge(look).unwrap());
    case.participants
}

fn failure(statement: &DefinitionPayload) -> RecordedFailure<'_> {
    RecordedFailure {
        at: Some(FAILED_AT),
        database: Some("shop"),
        session: Some("60"),
        lock: Some(LockFailure::NotInTime),
        statement: Some(statement),
        ..RecordedFailure::default()
    }
}

fn answer(failed: &[RecordedFailure<'_>], incidents: &[DerivedParticipants]) -> IncidentExplanation {
    let mut said = IncidentExplanation::default();
    let statement = DerivedStatement::new(sql("SELECT 60"));
    let failed_run =
        DerivedParticipant::without_session(statement, DerivedWhen::look(FAILED_AT), None, event_receipt());
    said.participants.add(failed_run).unwrap();
    of_failed_runs(said, failed, &DOUBLE_GRAMMAR, &ENGINE, who::FAILED_STATEMENT, incidents).unwrap()
}

/// The sessions for which somebody waited, by their number.
fn holders(answer: &IncidentExplanation) -> Vec<&str> {
    let held = |entry: &&DerivedParticipant| {
        entry.is(Role::HeadBlocker) || entry.is(Role::IntermediateBlocker) || entry.is(Role::LastKnownBlocker)
    };
    let mut ids: Vec<_> = answer.participants.entries.iter().filter(held).map(DerivedParticipant::id).collect();
    ids.sort_unstable();
    ids
}

fn named(failed: &RecordedFailure<'_>, incidents: &[DerivedParticipants]) -> usize {
    holders(&answer(std::slice::from_ref(failed), incidents)).len()
}

#[test]
fn a_statement_that_did_not_get_a_lock_names_who_held_it() {
    let statement = sql("SELECT 60");
    let failed = failure(&statement);
    let named = answer(std::slice::from_ref(&failed), &[incident(JUST_BEFORE, "71")]);
    assert_eq!((holders(&named), named.limitations.len()), (vec!["71"], 0));
    let [(_, claim)] = named.claims.as_slice() else { panic!("{:?}", named.claims) };
    assert_eq!(*claim, message!("view.case.waited_before_failing"));
    let mut case = CaseExplanation::default();
    case.add(named).unwrap();
    assert_ne!(case.judge(who::FAILED_STATEMENT).verdict.status, Status::Unestablished);

    let other = RecordedFailure { lock: None, ..failed };
    let unnamed = answer(&[other], &[incident(JUST_BEFORE, "71")]);
    assert_eq!((holders(&unnamed).len(), unnamed.claims.len(), unnamed.limitations.len()), (0, 0, 0));
}

#[test]
fn without_a_wait_right_before_the_answer_says_what_is_missing() {
    let statement = sql("SELECT 60");
    let of = |lock, deadlock| RecordedFailure { lock: Some(lock), deadlock, ..failure(&statement) };
    let limits = |failed: RecordedFailure<'_>| answer(&[failed], &[]).limitations;
    assert_eq!(limits(of(LockFailure::NotInTime, None)), [message!("view.case.limit.lock_holder_unseen")]);
    assert_eq!(limits(of(LockFailure::Deadlock, None)), [message!("view.case.limit.deadlock_unseen")]);
    let graph = Deadlock::new("log", None, vec![], vec![]);
    assert_eq!(limits(of(LockFailure::Deadlock, Some(graph))), [], "the log itself names everybody");
}

/// The wait has to end with this error, so it was seen at most a minute before, and never after it.
#[test]
fn only_a_wait_right_before_the_error_can_be_the_one_that_failed() {
    let statement = sql("SELECT 60");
    let at = |at: &str| named(&failure(&statement), &[incident(at, "71")]);
    let seen = ["2026-11-13T10:04:00Z", FAILED_AT, "2026-11-13T10:03:59Z", "2026-11-13T10:05:01Z"];
    assert_eq!(seen.map(at), [1, 1, 0, 0]);
    let undated = RecordedFailure { at: None, ..failure(&statement) };
    assert_eq!(named(&undated, &[incident(JUST_BEFORE, "71")]), 0);
}

#[test]
fn a_wait_of_another_run_says_nothing_about_the_failed_one() {
    let known = [incident(JUST_BEFORE, "71")];
    let statement = |text: &str| {
        let statement = sql(text);
        named(&failure(&statement), &known)
    };
    // A log can have the parameters before the statement and a separator after it.
    let texts = ["SELECT 60", "SELECT 60;\n", "(@id int)SELECT 60", "SELECT 61", "SELECT 60; SELECT 61", ""];
    assert_eq!(texts.map(statement), [1, 1, 1, 0, 0, 0]);
    let mut cut = sql("SELECT 60");
    if let DefinitionPayload::Available { cut_by_source, .. } = &mut cut {
        *cut_by_source = true;
    }
    assert_eq!(named(&failure(&cut), &known), 0, "nobody knows how it goes on");

    let same = sql("SELECT 60");
    let session = |session| named(&RecordedFailure { session, ..failure(&same) }, &known);
    assert_eq!([Some("60"), None, Some("61")].map(session), [1, 1, 0]);
    let database = |database| named(&RecordedFailure { database, ..failure(&same) }, &known);
    assert_eq!([Some("shop"), Some("shop-2"), Some(""), None].map(database), [1, 0, 0, 0]);
    assert_eq!(named(&RecordedFailure { statement: None, ..failure(&same) }, &known), 0);
}

/// Without a name for the wait, the mode in which the lock was asked for shows what it is.
#[test]
fn only_a_wait_for_a_lock_counts() {
    let statement = sql("SELECT 60");
    let of = |name: Option<&str>, mode: Option<&str>| {
        let mut incident = incident(JUST_BEFORE, "71");
        for edge in &mut incident.edges {
            (edge.wait_type, edge.mode) = (name.map(Into::into), mode.map(Into::into));
        }
        named(&failure(&statement), &[incident])
    };
    assert_eq!([of(Some("CUSTOM_LOCK"), None), of(None, Some("CUSTOM_WRITE"))], [1, 1]);
    assert_eq!([of(Some("DISK_READ"), Some("CUSTOM_WRITE")), of(None, None)], [0, 0]);
}

/// An incident can go on for hours, and then others can hold the lock than at first.
#[test]
fn who_held_a_lock_at_another_time_is_not_blamed() {
    let statement = sql("SELECT 60");
    let looks = [("2026-11-13T09:00:00Z", "71"), ("2026-11-13T10:04:30Z", "72"), (JUST_BEFORE, "73")];
    let long = together(looks.map(|(at, blocker)| incident(at, blocker)));
    let named = answer(&[failure(&statement)], std::slice::from_ref(&long));
    assert_eq!(holders(&named), ["73"], "the last look before the error");
    assert!(named.participants.edges.iter().all(|edge| edge.observed_at == JUST_BEFORE));
    let earlier = RecordedFailure { at: Some("2026-11-13T10:04:40Z"), ..failure(&statement) };
    assert_eq!(holders(&answer(&[earlier], &[long])), ["72"]);
}

#[test]
fn everybody_in_the_chain_is_named_and_nobody_beside_it() {
    let statement = sql("SELECT 60");
    let mut between = request("71");
    waits_on(&mut between, vec![session_owner(&request::<std::convert::Infallible>("72"))]);
    let chain = look(JUST_BEFORE, &[waiting_for("71"), between, request("72")]);
    let mut beside = request("61");
    waits_on(&mut beside, vec![session_owner(&request::<std::convert::Infallible>("81"))]);
    let both = together([chain, look(JUST_BEFORE, &[beside, request("81")])]);
    assert_eq!(holders(&answer(&[failure(&statement)], &[both])), ["71", "72"]);
}

/// The next session can have the same number, so nothing is known about what it ran.
#[test]
fn a_session_that_is_known_only_by_its_number_confirms_no_statement() {
    let statement = sql("SELECT 60");
    let mut waiter = waiting_for("71");
    waiter.wait.as_mut().unwrap().owners = vec![ActivityWaitOwner::Session { id: "71".into(), generation: None }];
    let named = answer(&[failure(&statement)], &[look(JUST_BEFORE, &[waiter])]);
    assert_eq!(holders(&named).len(), 1);
    let holder = named.participants.entries.iter().find(|entry| entry.is(Role::LastKnownBlocker)).unwrap();
    assert!(matches!(holder.actor, Some(DerivedActor::WaitOwner(_))) && holder.statements.is_empty());
    let mut case = CaseExplanation::default();
    case.add(named).unwrap();
    assert_eq!(case.judge(who::FAILED_STATEMENT).verdict.status, Status::Unestablished);
}

/// The incident is told by one failure, and it has others like it.
#[test]
fn the_wait_of_each_failure_of_the_incident_counts() {
    let statement = sql("SELECT 60");
    let told_by = RecordedFailure { at: Some("2026-11-13T12:00:00Z"), ..failure(&statement) };
    let named = answer(&[told_by, failure(&statement)], &[incident(JUST_BEFORE, "71")]);
    assert_eq!((holders(&named), named.limitations.len()), (vec!["71"], 0));
}
