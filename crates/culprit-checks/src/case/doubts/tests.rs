use super::super::{
    Case, CaseExplanation, JudgedExplanation, Originals, Role, Status,
    tests::{FIRST, OWN_TRANSACTION, affected, edge, head, native, responsible, seen, with},
};
use super::*;
use crate::blocking::made_up_engine::ANYBODY;
use culprit_model::derived_diagnosis::DerivedClaimKind as Claim;
use culprit_protocol::derived_diagnosis::participants::{
    DerivedParticipant, DerivedParticipants, DerivedStatementProof,
};

const WARNING: &str = "The statement may not have the lock.";
const ADVICE: &str = "Commit right after the statement.";

fn waiting_for(end: DerivedParticipant) -> DerivedParticipants {
    let mut known = Case::default();
    let [to, from] = [end, affected("75")].map(|one| known.add(one).unwrap());
    known.connect(edge(&from, &to, 4_000)).unwrap();
    known.participants
}

/// Everything that an answer can say has the warning, alone or next to something else.
fn warned(participants: DerivedParticipants) -> IncidentExplanation {
    let next_to = |other: &str| Message::append_section(other.into(), WARNING.into());
    let mut words = IncidentExplanation { participants, ..IncidentExplanation::default() };
    words.append_victim_message(next_to("Session 75 waited."));
    words.append_action_message(next_to("Look at session 61."));
    words.append_verify_message(next_to("Look again."));
    words.claim(Claim::Observed, next_to("Session 61 had a lock."));
    words.claim(Claim::Hypothesis, WARNING.into());
    words.add_limitation(WARNING.into());
    words.doubt(WARNING.into(), StatementEvidence::StatementTransaction, Some(ADVICE.into()));
    words
}

fn judged(answer: IncidentExplanation) -> JudgedExplanation {
    let mut case = CaseExplanation::default();
    case.add(answer).unwrap();
    case.judge(ANYBODY)
}

fn proven() -> DerivedParticipants {
    waiting_for(with(head("61"), responsible(native("s"), OWN_TRANSACTION)))
}

fn said(answer: &JudgedExplanation) -> Vec<String> {
    let said = &answer.explanation;
    let words = [&said.victim_summary, &said.action, &said.verify].into_iter().flatten();
    words.chain(said.claims.iter().map(|(_, claim)| claim)).chain(&said.limitations).map(Message::render).collect()
}

fn times(answer: &JudgedExplanation, text: &str) -> usize {
    said(answer).iter().map(|said| said.matches(text).count()).sum()
}

#[test]
fn a_warning_goes_everywhere_as_soon_as_the_statement_is_proven() {
    let answer = judged(warned(proven()));
    assert_eq!(answer.verdict.status, Status::StatementConfirmed);
    assert_eq!((times(&answer, WARNING), times(&answer, ADVICE)), (0, 6));
    assert_eq!(answer.explanation.action.unwrap().render(), format!("Look at session 61.\n\n{ADVICE}"));
}

#[test]
fn a_warning_stays_as_long_as_that_kind_of_proof_is_missing() {
    let unproven = judged(warned(waiting_for(head("61"))));
    assert_eq!(unproven.verdict.status, Status::ActorOnly);
    assert_eq!((times(&unproven, WARNING), times(&unproven, ADVICE)), (6, 0));
    let page = seen("61", Role::Holder, FIRST, None);
    let other = judged(warned(waiting_for(with(page, responsible(native("s"), DerivedStatementProof::RunningTask)))));
    assert_eq!(other.verdict.status, Status::StatementConfirmed, "it had the page");
    assert_eq!(times(&other, WARNING), 6, "and nothing says that it took a lock");
}

/// A second read brings the proof, and the warning is from the first one.
#[test]
fn a_proof_settles_the_warnings_of_every_answer_about_the_same_case() {
    let mut case = CaseExplanation::default();
    case.add(warned(waiting_for(head("61")))).unwrap();
    case.add(IncidentExplanation { participants: proven(), ..IncidentExplanation::default() }).unwrap();
    assert_eq!(times(&case.judge(ANYBODY), WARNING), 0);
}

/// The earlier answer is saved, and one of its originals is gone. Whether it had the proof already or not, nothing is said
/// twice and nothing warns any more.
#[test]
fn the_words_of_the_earlier_answer_are_settled_too() {
    for then in [proven(), waiting_for(head("61"))] {
        let first = judged(warned(then));
        let mut next = CaseExplanation::after(first.explanation, first.verdict.impact, Originals::SomeAreGone).unwrap();
        next.add(warned(proven())).unwrap();
        let next = next.judge(ANYBODY);
        assert_eq!((times(&next, WARNING), times(&next, ADVICE)), (0, 6), "{:?}", said(&next));
    }
}

#[test]
fn a_text_with_nothing_in_its_place_goes() {
    let mut words = warned(proven());
    words.doubts = vec![Doubt { then: None, ..words.doubts.remove(0) }];
    words.verify = Some(WARNING.into());
    let answer = judged(words).explanation;
    assert_eq!(answer.action.unwrap().render(), "Look at session 61.");
    assert_eq!((answer.verify, answer.claims.len()), (None, 1));
    assert!(answer.limitations.is_empty());
}
