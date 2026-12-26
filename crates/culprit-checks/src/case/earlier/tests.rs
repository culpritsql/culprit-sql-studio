use super::super::{
    CaseExplanation, CasePart, JudgedExplanation, Originals, Role, Status,
    tests::{
        FIRST, LATER, OWN_TRANSACTION, affected, case, edge, head, look, native, proven_for, responsible, seen, with,
    },
};
use crate::blocking::made_up_engine::ANYBODY;
use culprit_model::{
    derived_diagnosis::DerivedClaimKind as Claim,
    error_detail::DeliveryProblem,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    batch_id,
    derived_diagnosis::{
        DerivedMachines,
        explanation::IncidentExplanation,
        participants::{DerivedParticipant, DerivedParticipants, DerivedStatementProof},
    },
};

fn waited(session: &'static str, ms: f64) -> Message {
    let elapsed = MessageValue::Duration(ms);
    message!("view.case.wait.named_for", waiter = session, blocker = "Session 61", elapsed = elapsed)
}

/// Session 75 waited for session 61, whose own statement is known to have the lock.
fn blocked() -> DerivedParticipants {
    let mut known = case([with(head("61"), responsible(native("s"), OWN_TRANSACTION)), affected("75")]);
    known.connect(edge("75", "61", 4_000)).unwrap();
    known.participants
}

fn machines(said: &'static str) -> Option<DerivedMachines> {
    Some(DerivedMachines { read: None, said: vec![Message::from(said).into()] })
}

fn first_answer() -> JudgedExplanation {
    let mut answer = CaseExplanation::default();
    let said = IncidentExplanation {
        victim_summary: Some("Session 75 waited.".into()),
        action: Some("Look at session 61.".into()),
        participants: blocked(),
        machines: machines("Node n1 had 1 GB left."),
        ..IncidentExplanation::default()
    };
    answer.add(said).unwrap();
    answer.claim(Claim::Observed, waited("75", 4_000.0));
    answer.claim(Claim::Hypothesis, "It may happen again.".into());
    answer.judge(ANYBODY)
}

fn after(earlier: JudgedExplanation) -> CaseExplanation {
    CaseExplanation::after(earlier.explanation, earlier.verdict.impact, Originals::SomeAreGone).unwrap()
}

fn next_answer(add: impl FnOnce(&mut CaseExplanation)) -> JudgedExplanation {
    let mut next = after(first_answer());
    add(&mut next);
    next.judge(ANYBODY)
}

#[test]
fn an_answer_without_its_originals_still_names_who_is_responsible() {
    let (first, next) = (first_answer(), next_answer(|_| {}));
    assert_eq!(first.verdict.status, Status::StatementConfirmed);
    assert_eq!(next.verdict, first.verdict);
    assert_eq!(next.explanation.participants, first.explanation.participants);
    assert_eq!(next.explanation.claims, first.explanation.claims);
    assert_eq!(next.explanation.machines, first.explanation.machines);
    let words = |answer: &JudgedExplanation| {
        let said = &answer.explanation;
        [&said.victim_summary, &said.action, &said.verify].map(|text| text.as_ref().map(Message::render))
    };
    assert_eq!(words(&next), words(&first));
    let limit = message!("view.synthesis.limit.earlier_answer");
    assert!(next.explanation.limitations.contains(&limit) && !first.explanation.limitations.contains(&limit));
}

/// The earlier answer holds what was seen then, and it says nothing about another moment.
#[test]
fn a_proof_for_another_moment_confirms_nothing_whichever_of_the_two_the_earlier_answer_had() {
    let as_head = || case([head("61")]).participants;
    let proof = || proven_for(look(LATER), native("s"), DerivedStatementProof::RunningTask);
    let in_the_middle = || case([with(seen("61", Role::IntermediateBlocker, LATER, Some(true)), proof())]).participants;
    let answer = |participants| IncidentExplanation { participants, ..IncidentExplanation::default() };
    for (first, later) in [(as_head(), in_the_middle()), (in_the_middle(), as_head())] {
        let mut before = CaseExplanation::default();
        before.add(answer(first)).unwrap();
        let before = before.judge(ANYBODY);
        let saved = serde_json::to_string(&before.explanation.participants).unwrap();
        let saved = answer(serde_json::from_str(&saved).unwrap());
        let mut next = CaseExplanation::after(saved, before.verdict.impact, Originals::AllAreHere).unwrap();
        next.add(answer(later)).unwrap();
        let next = next.judge(ANYBODY);
        assert_eq!(next.verdict.status, Status::ActorOnly);
        assert!(next.explanation.participants.entries[0].statements.contains(&proof()), "it stays, for its own moment");
    }
}

/// Otherwise an incident that goes on for a day would grow with each of its revisions.
#[test]
fn nothing_grows_if_the_same_is_said_again_and_again() {
    let mut answer = first_answer();
    for minutes in 1..5 {
        let mut next = after(answer.clone());
        let again = IncidentExplanation { participants: blocked(), ..IncidentExplanation::default() };
        next.add(again).unwrap();
        next.claim(Claim::Observed, waited("75", 60_000.0 * f64::from(minutes)));
        let next = next.judge(ANYBODY);
        assert_eq!(next.explanation.participants, answer.explanation.participants);
        assert_eq!(next.explanation.claims.len(), 2);
        assert_eq!(next.explanation.claims[0].1, waited("75", 60_000.0 * f64::from(minutes)), "the last measurement");
        assert_eq!(next.explanation.limitations.len(), 1);
        answer = next;
    }
}

#[test]
fn a_new_answer_adds_who_came_later_and_says_its_own_words() {
    let next = next_answer(|next| {
        let later = case([seen("80", Role::Affected, LATER, Some(true))]).participants;
        let said = IncidentExplanation {
            victim_summary: Some("Session 80 waited, too.".into()),
            participants: later,
            ..IncidentExplanation::default()
        };
        next.add(said).unwrap();
        next.claim(Claim::Observed, waited("80", 9_000.0));
        for newer in ["Node n1 had 2 GB left.", "Node n1 had 3 GB left."] {
            next.add(IncidentExplanation { machines: machines(newer), ..IncidentExplanation::default() }).unwrap();
        }
    });
    let said = &next.explanation;
    assert_eq!(said.victim_summary.as_ref().unwrap().render(), "Session 80 waited, too.");
    assert_eq!(said.action.as_ref().unwrap().render(), "Look at session 61.", "nobody said a newer one");
    assert_eq!(said.machines, machines("Node n1 had 3 GB left."), "the machines have one answer");
    let claims: Vec<_> = said.claims.iter().map(|(kind, claim)| (*kind, claim.clone())).collect();
    let hypothesis = (Claim::Hypothesis, "It may happen again.".into());
    assert_eq!(
        claims,
        [(Claim::Observed, waited("75", 4_000.0)), (Claim::Observed, waited("80", 9_000.0)), hypothesis]
    );
    let first_seen = |id: &str| said.participants.get(id).unwrap().sightings[0].observed_at.clone();
    assert_eq!(["61", "75", "80"].map(first_seen), [FIRST, FIRST, LATER]);
    assert_eq!(next.verdict.status, Status::StatementConfirmed);
}

#[test]
fn an_earlier_answer_that_gave_the_cause_counts_as_one() {
    assert!(after(first_answer()).has_claims());
    let silent = IncidentExplanation { participants: blocked(), ..IncidentExplanation::default() };
    assert!(
        !CaseExplanation::after(silent, first_answer().verdict.impact, Originals::SomeAreGone).unwrap().has_claims()
    );
}

/// A capture that the incident no longer links to can be the only one that had the proof. Everything else is read again, so
/// it is also said again, as it is now.
#[test]
fn if_every_linked_original_is_here_only_the_participants_come_from_the_earlier_answer() {
    let first = first_answer();
    let JudgedExplanation { explanation, verdict } = first.clone();
    let next = CaseExplanation::after(explanation, verdict.impact, Originals::AllAreHere).unwrap();
    assert!(!next.has_claims());
    let next = next.judge(ANYBODY);
    assert_eq!(next.verdict, first.verdict);
    assert_eq!(next.explanation.participants, first.explanation.participants);
    let said = &next.explanation;
    assert!(said.claims.is_empty() && said.limitations.is_empty() && said.action.is_none(), "{said:?}");
}

#[test]
fn a_later_proof_that_contradicts_the_earlier_answer_takes_the_confirmation_away_and_both_stay() {
    let proven = |id: &str| responsible(native(id), OWN_TRANSACTION);
    let read = |id: &str| IncidentExplanation {
        participants: case([with(head("61"), proven(id))]).participants,
        ..IncidentExplanation::default()
    };
    let same = next_answer(|next| next.add(read("s")).unwrap());
    assert_eq!(same.verdict.status, Status::StatementConfirmed);
    let mut other = next_answer(|next| next.add(read("other")).unwrap());
    // It stays so, whatever the next readings add.
    for _ in 0..2 {
        assert_eq!(other.verdict.status, Status::CandidatesOnly);
        let head = other.explanation.participants.get("61").unwrap();
        let named: Vec<_> = head.statements.iter().filter_map(|known| known.statement().identity.clone()).collect();
        assert!([native("s"), native("other")].iter().all(|one| named.contains(one)), "{named:?}");
        let said: Vec<_> = other.explanation.limitations.iter().map(Message::render).collect();
        let is_said = |limit: &String| limit.contains("At most one of them can be right");
        assert_eq!(said.iter().filter(|limit| is_said(limit)).count(), 1, "{said:?}");
        let mut next = after(other);
        next.add(read("s")).unwrap();
        other = next.judge(ANYBODY);
    }
}

#[test]
fn an_answer_that_there_was_no_room_for_is_missed_from_then_on() {
    let limit = message!("view.synthesis.limit.earlier_answer_not_kept");
    let mut next = CaseExplanation::default();
    next.miss_the_earlier_answer();
    let mut answer = next.judge(ANYBODY);
    for originals in [Originals::AllAreHere, Originals::SomeAreGone] {
        assert_eq!(answer.explanation.limitations.iter().filter(|said| **said == limit).count(), 1);
        let JudgedExplanation { explanation, verdict } = answer;
        answer = CaseExplanation::after(explanation, verdict.impact, originals).unwrap().judge(ANYBODY);
    }
    assert!(answer.explanation.limitations.contains(&limit));
}

/// The same answer, and session 80 that only another capture showed.
fn answer_from_two_captures() -> JudgedExplanation {
    let mut answer = CaseExplanation::default();
    let JudgedExplanation { explanation, .. } = first_answer();
    answer.add(explanation).unwrap();
    let mut alone = seen("80", Role::Affected, LATER, Some(true));
    let row = &mut alone.sightings[0].evidence;
    row.capture.observation_id = "another-capture".into();
    row.batch_id = batch_id(&row.capture.observation_id, row.stream).unwrap();
    let added = IncidentExplanation { participants: case([alone]).participants, ..IncidentExplanation::default() };
    answer.add(added).unwrap();
    answer.judge(ANYBODY)
}

/// The two cases stand side by side, so that nobody joins them again. A file that is damaged or gone takes nothing away
/// that was established from it. A capture that is here just as it was and can't be right takes away whatever rests on it.
#[test]
fn what_an_earlier_answer_established_outlives_the_loss_of_its_capture_and_not_its_refusal() {
    let answer = answer_from_two_captures();
    assert_eq!(answer.verdict.status, Status::StatementConfirmed);
    let refused = answer.explanation.participants.get("61").unwrap().sightings[0].evidence.capture.clone();
    let next = |originals| {
        let JudgedExplanation { explanation, verdict } = answer.clone();
        CaseExplanation::after(explanation, verdict.impact, originals).unwrap().judge(ANYBODY)
    };

    let gone = next(Originals::SomeAreGone);
    assert_eq!((gone.verdict.status, &gone.verdict.impact), (answer.verdict.status, &answer.verdict.impact));
    assert_eq!(gone.explanation.participants, answer.explanation.participants);
    assert_eq!(gone.explanation.claims, answer.explanation.claims);
    assert_eq!(gone.explanation.limitations, [message!("view.synthesis.limit.earlier_answer")]);

    let refused = next(Originals::SomeAreRefused(vec![refused]));
    assert_eq!(refused.verdict.status, Status::Unestablished);
    let left: Vec<_> = refused.explanation.participants.entries.iter().map(DerivedParticipant::id).collect();
    assert_eq!(left, ["80"], "it was seen elsewhere");
    assert!(refused.explanation.participants.edges.is_empty() && refused.explanation.participants.is_valid());
    assert!(refused.explanation.claims.is_empty() && refused.explanation.action.is_none());
}

#[test]
fn an_answer_without_one_of_its_parts_names_it_once_and_keeps_the_rest() {
    let mut next = after(first_answer());
    let reason = DeliveryProblem::Integrity.error();
    next.go_without(CasePart::ChainAnswer, &reason);
    next.go_without(CasePart::ChainAnswer, &reason);
    let next = next.judge(ANYBODY);
    assert_eq!(next.verdict.status, Status::StatementConfirmed);
    assert_eq!(next.explanation.claims, first_answer().explanation.claims);
    let gone = message!("view.synthesis.limit.earlier_answer");
    assert_eq!(next.explanation.limitations, [CasePart::ChainAnswer.missing(&reason), gone]);
}
