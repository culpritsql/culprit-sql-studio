//! A read that doesn't show a trouble any more, and what its incident says of the end.
use super::*;
use crate::{
    diagnostic_revision::{ReadLacks, UnseenEnd},
    source_read::tests::{
        at,
        episode::{Episode, Signal, evidence},
        incident,
    },
};
use DiagnosticLifecycle::{Active, NoLongerObserved, Uncertain};

/// What a read of this minute writes about the incident. `miss` is what it says of the trouble. `None` if it shows it.
/// Four minutes without the trouble are long here.
fn next(before: &Episode, minute: u32, miss: Option<fn() -> Miss>) -> Option<Episode> {
    let history = &before.0;
    let (row, now) = (evidence(&format!("read {minute}")), at(minute));
    let input = row.capture_ref();
    let checkpoint = DiagnosticCheckpoint {
        controller_version: 1,
        target: history.scope.target.clone(),
        input: evidence("earlier").capture_ref(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![before.clone()],
    };
    let mut batch =
        ObservationBatch::admit(Some(&checkpoint), &[], &history.scope, &input, &now, now.as_str()).unwrap();
    if miss.is_none() {
        assert!(batch.observe(&history.signal, &row, |_, _| Ok(())).unwrap());
    }
    let is_long = |since: &UtcInstant, now: &UtcInstant| (now.datetime() - since.datetime()).num_minutes() >= 4;
    batch.review_absences(is_long, |_| Some(Absence { miss: miss?(), issue: None }));
    let commit = batch.finish().unwrap();
    assert!(commit.refusals.is_empty(), "{:?}", commit.refusals);
    commit.revisions.into_iter().next().map(|revision| revision.episode)
}

const LIMIT: fn() -> Miss = || Miss::Unseen(ReadLacks::Limit { taken: 500 });
const PART: fn() -> Miss = || Miss::Unseen(ReadLacks::Part);

fn told(episode: &Episode) -> (DiagnosticLifecycle, Option<UnseenEnd>) {
    (episode.0.lifecycle, episode.0.unseen_end.clone())
}
fn missed(since: u32, until: Option<u32>, why: ReadLacks) -> Option<UnseenEnd> {
    Some(UnseenEnd { since: at(since), until: until.map(at), why })
}

#[test]
fn an_incident_has_the_reason_of_the_last_read_until_somebody_sees_its_trouble_again() {
    let first = next(&Episode(incident(Signal::Waits)), 1, Some(LIMIT)).unwrap();
    assert_eq!(told(&first), (Uncertain, missed(1, None, ReadLacks::Limit { taken: 500 })));
    let one_less = || Miss::Unseen(ReadLacks::Limit { taken: 499 });
    assert!(next(&first, 2, Some(one_less)).is_none(), "one session more or less is no news");
    let other = next(&first, 2, Some(PART)).unwrap();
    assert_eq!(told(&other), (Uncertain, missed(1, None, ReadLacks::Part)), "the first miss stays");

    // Whoever sees the trouble again starts the time again too.
    let seen = next(&other, 3, None).unwrap();
    assert_eq!(told(&seen), (Active, None));
    let again = next(&seen, 6, Some(PART)).unwrap();
    assert_eq!(told(&again), (Uncertain, missed(6, None, ReadLacks::Part)));
}

/// Nobody read for a long time after the first miss, or the reads failed. That alone never ends the incident.
#[test]
fn only_a_read_that_looked_for_the_trouble_long_after_the_first_miss_is_the_last_one() {
    let first = next(&Episode(incident(Signal::Waits)), 1, Some(PART)).unwrap();
    for minute in [4, 5, 40] {
        assert!(next(&first, minute, Some(|| Miss::Open)).is_none(), "a read that didn't look says nothing");
    }
    assert!(next(&first, 4, Some(PART)).is_none(), "not long enough");
    let last = next(&first, 40, Some(PART)).unwrap();
    assert_eq!(told(&last), (Uncertain, missed(1, Some(40), ReadLacks::Part)));
    // The first read after such a gap is the first miss, however long ago the trouble was seen.
    let late = next(&Episode(incident(Signal::Waits)), 40, Some(PART)).unwrap();
    assert_eq!(told(&late), (Uncertain, missed(40, None, ReadLacks::Part)));
}

#[test]
fn it_ends_with_its_reason_and_the_next_one_names_it() {
    let end = |episode: &Episode| {
        let mut ended = episode.clone();
        ended.0.stop_observing(true, &DiagnosticAnalysisIssue::EvidenceUnavailable).unwrap();
        ended
    };
    let first = next(&Episode(incident(Signal::Waits)), 1, Some(PART)).unwrap();
    let last = next(&first, 5, Some(PART)).unwrap();
    let ended = end(&last);
    assert_eq!(told(&ended), (NoLongerObserved, missed(1, Some(5), ReadLacks::Part)));
    assert!(ended.0.following_is_consistent());
    assert_eq!(last.0.check_successor(&ended.0), Ok(()));
    assert_eq!(ended.0.as_earlier(&at(9)).map(|earlier| earlier.ended_at), Some(at(5)));

    // If nobody reads its database any more, that is the reason, whatever the last read said.
    let unread = end(&first);
    assert_eq!(told(&unread), (NoLongerObserved, None));
    assert_eq!(unread.0.as_earlier(&at(9)), None);
}

/// Another server answers for its database, and nothing proves that this one took over.
#[test]
fn an_incident_whose_server_nobody_reads_ends_with_that_reason_and_not_as_over() {
    let lost = |episode: &Episode, since, until| {
        let mut ended = episode.clone();
        ended.0.lose_server(true, &DiagnosticAnalysisIssue::NativeContextGone, (&at(since), &at(until))).unwrap();
        ended
    };
    let open = Episode(incident(Signal::Waits));
    let missed_before = next(&open, 1, Some(PART)).unwrap();
    for before in [&open, &missed_before] {
        let ended = lost(before, 2, 6);
        assert_eq!(told(&ended), (NoLongerObserved, missed(2, Some(6), ReadLacks::OtherServer)));
        assert!(ended.0.following_is_consistent() && ended.0.recovery.is_none());
        assert_eq!(before.0.check_successor(&ended.0), Ok(()));
        assert_eq!(ended.0.as_earlier(&at(9)).map(|earlier| earlier.ended_at), Some(at(6)));
        assert_eq!(lost(&ended, 2, 9), ended, "it ends once");
    }
    let mut over = open.clone();
    let proof = crate::DiagnosticRecoveryProof::CompleteScope { capture: evidence("over").capture_ref() };
    over.0.mark_absent(Miss::Over(proof), &at(1), |_, _| false).unwrap();
    assert_eq!(lost(&over, 2, 6), over, "its end is known");
    let moment = Episode(incident(Signal::OneCapture));
    assert_eq!(lost(&moment, 2, 6), moment);

    // No read can say it of an open incident.
    let mut still_open = missed_before.0;
    still_open.unseen_end = missed(2, None, ReadLacks::OtherServer);
    assert!(!still_open.following_is_consistent());
}

#[test]
fn only_an_open_incident_without_a_proof_has_a_reason_and_only_the_last_read_ends_it() {
    let first = next(&Episode(incident(Signal::Waits)), 1, Some(PART)).unwrap().0;
    assert!(first.following_is_consistent());
    for lifecycle in [Active, NoLongerObserved, DiagnosticLifecycle::Resolved] {
        assert!(!HistoryOf::<Episode> { lifecycle, ..first.clone() }.following_is_consistent(), "{lifecycle:?}");
    }
    let backwards = missed(3, Some(2), ReadLacks::Part);
    assert!(!HistoryOf::<Episode> { unseen_end: backwards, ..first }.following_is_consistent());
}
