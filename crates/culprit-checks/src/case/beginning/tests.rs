use super::{
    super::{
        CaseExplanation, JudgedExplanation, Originals,
        tests::{FIRST, affected, case},
    },
    later,
};
use crate::blocking::made_up_engine::ANYBODY;
use culprit_model::i18n::Message;
use culprit_protocol::{DiagnosticCaptureRef, derived_diagnosis::explanation::IncidentExplanation};

/// An answer that names session 75, which only waited.
fn answered(add: impl FnOnce(&mut CaseExplanation)) -> JudgedExplanation {
    let mut answer = CaseExplanation::default();
    let participants = case([affected("75")]).participants;
    answer.add(IncidentExplanation { participants, ..IncidentExplanation::default() }).unwrap();
    add(&mut answer);
    answer.judge(ANYBODY)
}

/// The capture that showed session 75, and one that showed nobody.
fn captures() -> [DiagnosticCaptureRef; 2] {
    let read = affected("75").sightings[0].evidence.capture_ref();
    let mut other = read.clone();
    other.capture.observation_id = "another-capture".into();
    [read, other]
}

fn next(before: &JudgedExplanation, originals: Originals) -> CaseExplanation {
    let JudgedExplanation { explanation, verdict } = before.clone();
    CaseExplanation::after(explanation, verdict.impact, originals).unwrap()
}

/// What an answer says about a later beginning.
fn said(answer: &JudgedExplanation) -> Vec<&Message> {
    let limits = answer.explanation.limitations.iter();
    limits.filter(|limit| limit.restates(&later(""))).collect()
}

/// Whoever waited is somebody too. That the poll named nobody else doesn't make room for a later one.
#[test]
fn an_answer_that_knows_somebody_from_the_first_poll_keeps_its_beginning() {
    let [read, other] = captures();
    let before = answered(|_| {});
    let mut kept = next(&before, Originals::SomeAreGone);
    assert!(kept.begins_as_before(&read));
    assert!(said(&kept.judge(ANYBODY)).is_empty());

    assert!(!next(&before, Originals::SomeAreGone).begins_as_before(&other), "it never had that poll");
    let refused = Originals::SomeAreRefused(vec![read.capture.clone()]);
    assert!(!next(&before, refused).begins_as_before(&read), "what it said can't be right");
    assert!(!CaseExplanation::default().begins_as_before(&read), "there was no answer before");
}

#[test]
fn an_answer_that_began_with_a_later_poll_says_so_until_the_first_one_can_be_used() {
    let [read, opening] = captures();
    let mut before = answered(|answer| answer.begins_later(FIRST));
    for originals in [Originals::SomeAreGone, Originals::AllAreHere, Originals::SomeAreGone] {
        assert_eq!(said(&before), [&later(FIRST)]);
        let mut answer = next(&before, originals);
        assert!(answer.begins_as_before(&opening));
        before = answer.judge(ANYBODY);
    }
    assert_eq!(said(&before), [&later(FIRST)]);
    // Nobody asks how it began before if the first poll can be read again.
    assert!(said(&next(&before, Originals::AllAreHere).judge(ANYBODY)).is_empty());
    // Whoever it named can be wrong now, so it begins anew.
    assert!(!next(&before, Originals::SomeAreRefused(vec![read.capture])).begins_as_before(&opening));
}
