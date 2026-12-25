use super::super::{
    CaseExplanation, JudgedExplanation, Role, Status,
    tests::{
        FIRST, LATER, OWN_TRANSACTION, affected, case, edge, head, look, native, proven_for, responsible, seen, with,
    },
};
use culprit_model::{
    derived_diagnosis::DerivedClaimKind as Claim,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::derived_diagnosis::{
    explanation::IncidentExplanation,
    participants::{DerivedParticipants, DerivedStatementProof},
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

fn first_answer() -> JudgedExplanation {
    let mut answer = CaseExplanation::default();
    let said = IncidentExplanation {
        victim_summary: Some("Session 75 waited.".into()),
        action: Some("Look at session 61.".into()),
        participants: blocked(),
        ..IncidentExplanation::default()
    };
    answer.add(said).unwrap();
    answer.claim(Claim::Observed, waited("75", 4_000.0));
    answer.claim(Claim::Hypothesis, "It may happen again.".into());
    answer.judge()
}

fn after(earlier: JudgedExplanation) -> CaseExplanation {
    CaseExplanation::after(earlier.explanation, earlier.verdict.impact).unwrap()
}

fn next_answer(add: impl FnOnce(&mut CaseExplanation)) -> JudgedExplanation {
    let mut next = after(first_answer());
    add(&mut next);
    next.judge()
}

#[test]
fn an_answer_without_its_originals_still_names_who_is_responsible() {
    let (first, next) = (first_answer(), next_answer(|_| {}));
    assert_eq!(first.verdict.status, Status::StatementConfirmed);
    assert_eq!(next.verdict, first.verdict);
    assert_eq!(next.explanation.participants, first.explanation.participants);
    assert_eq!(next.explanation.claims, first.explanation.claims);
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
        let before = before.judge();
        let saved = serde_json::to_string(&before.explanation.participants).unwrap();
        let saved = answer(serde_json::from_str(&saved).unwrap());
        let mut next = CaseExplanation::after(saved, before.verdict.impact).unwrap();
        next.add(answer(later)).unwrap();
        let next = next.judge();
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
        let next = next.judge();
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
    });
    let said = &next.explanation;
    assert_eq!(said.victim_summary.as_ref().unwrap().render(), "Session 80 waited, too.");
    assert_eq!(said.action.as_ref().unwrap().render(), "Look at session 61.", "nobody said a newer one");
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
    assert!(!CaseExplanation::after(silent, first_answer().verdict.impact).unwrap().has_claims());
}
