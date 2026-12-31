//! What a read of a log opens, what it goes on with, and what it only remembers.
use super::*;
use crate::{
    diagnostic_revision::Moment,
    source_read::tests::{
        at,
        episode::{Episode, Signal, evidence},
        incident,
    },
};

type Checkpoint = DiagnosticCheckpoint<Episode>;
/// Whether an incident can open, and how many it takes if one isn't enough.
type Limit = (bool, Option<Often>);

const ONE: Limit = (true, None);
const THREE: Limit = (true, Some(Often::new(3, 1)));

/// The read of this minute shows that the same happened in each of these minutes. If it left out older entries, `since` says
/// where it begins.
fn read(before: Option<&Checkpoint>, minute: u32, found: &[u32], limit: Limit, since: Option<u32>) -> Checkpoint {
    let (signal, observation) = (Signal::LostMoment, evidence(&format!("read {minute}")));
    let (input, now, scope) = (observation.capture_ref(), at(minute), incident(signal).scope);
    let report = DiagnosticReport::OriginalObservation {
        observation,
        peers: vec![],
        left_out: 0,
        definitions: vec![],
        compared_with: None,
        verdict: None,
    };
    let found: Vec<_> = found.iter().map(|minute| Moment::at(&at(*minute))).collect();
    let since = since.map(|minute| MomentTime::Utc(at(minute)));
    let runs = Runs { failed: &found, went_well: &[] };
    let mut batch = ObservationBatch::admit(before, &[], &scope, &input, &now, now.as_str()).unwrap();
    batch.happen(&signal.key().unwrap(), &signal, limit, (runs, since.as_ref()), report).unwrap();
    let commit = batch.finish().unwrap();
    assert!(commit.refusals.is_empty(), "{:?}", commit.refusals);
    commit.checkpoint
}

/// How often the only incident has counted it, and where the log began if older entries may be missing.
fn told(after: &Checkpoint) -> Option<(u32, Option<MomentTime>)> {
    assert!(after.episodes.len() < 2);
    let moments = after.episodes.first()?.0.moments.clone().unwrap();
    Some((moments.times, moments.read_back_to))
}

#[test]
fn one_opens_an_incident_if_it_is_enough_and_the_same_one_is_no_news() {
    assert_eq!(told(&read(None, 5, &[3], (false, None), None)), None);
    let first = read(None, 5, &[3], ONE, None);
    assert_eq!(told(&first), Some((1, None)));
    assert_eq!(read(Some(&first), 10, &[3], ONE, None).episodes, first.episodes);
    assert_eq!(told(&read(Some(&first), 10, &[3, 8], (false, None), None)), Some((2, None)), "the incident is open");
}

#[test]
fn three_that_two_reads_bring_open_an_incident_and_two_only_wait_for_the_next_one() {
    let two = read(None, 5, &[1, 2], THREE, None);
    assert_eq!((told(&two), two.recorded.len()), (None, 1));
    let three = read(Some(&two), 10, &[2, 8], THREE, Some(2));
    assert_eq!(told(&three), Some((3, None)), "it shows one that was known, so it lacks none after that");
    assert_eq!(three.recorded, [], "the incident counts them now");
    assert_eq!(told(&read(Some(&three), 15, &[8, 12], THREE, None)), Some((4, None)), "one more is enough for that");
}

#[test]
fn a_read_that_left_out_older_entries_and_shows_none_that_was_known_may_lack_some() {
    let since = |minute| Some(MomentTime::Utc(at(minute)));
    let first = read(None, 5, &[3, 4], ONE, Some(2));
    assert_eq!(told(&first), Some((2, since(2))));
    assert_eq!(told(&read(Some(&first), 10, &[4, 8], ONE, Some(4))), Some((3, since(2))));
    assert_eq!(told(&read(Some(&first), 10, &[8], ONE, Some(7))), Some((3, since(7))));
}
