use super::FocusResult;
use crate::{
    DiagnosticAnalysisStatus as Status, DiagnosticRecoveryProof,
    collector_fleet::DiagnosticAnalysisIssue as Issue,
    diagnostic_revision::{HistoryOf, Miss, kept_answers::tests::texts},
    source_read::tests::{
        at,
        episode::{Episode, Report, Signal, evidence},
        incident,
    },
};

type Answer = FocusResult<Report>;

fn resolve(wait: &mut HistoryOf<Episode>) {
    let proof = DiagnosticRecoveryProof::CompleteScope { capture: evidence("quiet").capture_ref() };
    wait.mark_absent(Miss::Over(proof), &at(5), |_, _| false).unwrap();
}

#[test]
fn a_late_lookup_is_unresolved_only_after_the_wait_ends() {
    for issue in [Issue::NativeContextGone, Issue::not_in_time()] {
        let mut wait = incident(Signal::Waits);
        let late = Answer::partial(None, issue.clone());
        late.clone().install(&mut wait);
        assert_eq!(wait.analysis, Status::Partial);

        resolve(&mut wait);
        late.install(&mut wait);
        assert_eq!((wait.analysis, wait.issue), (Status::Unresolved, Some(issue)));
    }
}

#[test]
fn a_preliminary_timeout_after_recovery_leaves_the_primary_question_pending() {
    let mut wait = incident(Signal::Waits);
    resolve(&mut wait);
    let issue = Issue::not_in_time();
    Answer::awaiting_context(Some(issue.clone())).install(&mut wait);
    assert_eq!((wait.analysis, wait.issue), (Status::Pending, Some(issue)));
}

#[test]
fn a_lookup_after_the_primary_question_keeps_what_that_one_came_to() {
    let refused = Issue::EvidenceUnavailable;
    for state in [Status::Deferred, Status::Partial] {
        for missing in [None, Some(Issue::not_in_time())] {
            let mut wait = incident(Signal::Waits);
            (wait.analysis, wait.issue) = (state, Some(refused.clone()));
            Answer::awaiting_context(missing).with_answer(texts("later", &["blocker"])).install(&mut wait);
            assert_eq!((wait.analysis, wait.issue), (state, Some(refused.clone())));
            assert!(wait.answers[0].has_text_of_a_blocker);
        }
    }
}

#[test]
fn unavailable_evidence_does_not_mean_the_lookup_came_too_late() {
    let mut wait = incident(Signal::Waits);
    resolve(&mut wait);
    Answer::partial(None, Issue::EvidenceUnavailable).install(&mut wait);
    assert_eq!((wait.analysis, wait.issue), (Status::Partial, Some(Issue::EvidenceUnavailable)));
}

#[test]
fn a_late_lookup_keeps_the_blocker_statement_as_a_partial_answer() {
    let mut wait = incident(Signal::Waits);
    Answer::awaiting_context(None).with_answer(texts("early", &["blocker"])).install(&mut wait);
    let saved = wait.answers.clone();
    assert!(saved[0].has_text_of_a_blocker);

    resolve(&mut wait);
    Answer::partial(None, Issue::NativeContextGone).install(&mut wait);
    assert_eq!(wait.analysis, Status::Partial);
    assert_eq!(wait.answers, saved);
}
