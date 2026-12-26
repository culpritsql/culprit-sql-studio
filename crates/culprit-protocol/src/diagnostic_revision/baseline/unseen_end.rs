//! A poll that doesn't show a trouble any more, and what its incident says of the end.
use super::*;
use crate::source_read::tests::{
    at,
    episode::{Episode, Signal, evidence},
    incident,
};
use DiagnosticLifecycle::{Active, NoLongerObserved, Uncertain};

/// What a poll writes about the incident. `why` is the reason of one that doesn't show the trouble. `None` if it does.
fn next(before: &Episode, number: u32, why: Option<UnseenEnd>) -> Option<Episode> {
    let history = &before.0;
    let row = evidence(["first", "second", "third"][number as usize]);
    let (input, now) = (row.capture_ref(), at(number));
    let checkpoint = DiagnosticCheckpoint {
        controller_version: 1,
        target: history.scope.target.clone(),
        input: evidence("earlier").capture_ref(),
        watch: None,
        ended: vec![],
        recorded: vec![],
        episodes: vec![before.clone()],
    };
    let mut batch =
        ObservationBatch::admit(Some(&checkpoint), &[], &history.scope, &input, &now, now.as_str()).unwrap();
    if why.is_none() {
        assert!(batch.observe(&history.signal, &row, |_, _| Ok(())).unwrap());
    }
    batch.review_absences(|_| Some(Absence { recovery: None, issue: None, unseen_end: why.clone() }));
    let commit = batch.finish().unwrap();
    assert!(commit.refusals.is_empty(), "{:?}", commit.refusals);
    commit.revisions.into_iter().next().map(|revision| revision.episode)
}

#[test]
fn an_incident_has_the_reason_of_the_last_poll_until_somebody_sees_its_trouble_again() {
    let told = |episode: &Episode| (episode.0.lifecycle, episode.0.unseen_end.clone());
    let limit = |taken| Some(UnseenEnd::Limit { taken });
    let missed = next(&Episode(incident(Signal::Waits)), 1, limit(500)).unwrap();
    assert_eq!(told(&missed), (Uncertain, limit(500)));
    assert!(next(&missed, 2, limit(498)).is_none(), "one session more or less is no news");
    assert_eq!(told(&next(&missed, 2, Some(UnseenEnd::Part)).unwrap()), (Uncertain, Some(UnseenEnd::Part)));
    assert_eq!(told(&next(&missed, 2, None).unwrap()), (Active, None));
}

#[test]
fn only_an_uncertain_incident_has_a_reason() {
    let missed = next(&Episode(incident(Signal::Waits)), 1, Some(UnseenEnd::Part)).unwrap().0;
    assert!(missed.following_is_consistent());
    let mut unobserved = missed.clone();
    unobserved.stop_observing(true, &DiagnosticAnalysisIssue::EvidenceUnavailable).unwrap();
    assert_eq!((unobserved.lifecycle, &unobserved.unseen_end), (NoLongerObserved, &None));
    for lifecycle in [Active, NoLongerObserved] {
        assert!(!HistoryOf::<Episode> { lifecycle, ..missed.clone() }.following_is_consistent(), "{lifecycle:?}");
    }
}
