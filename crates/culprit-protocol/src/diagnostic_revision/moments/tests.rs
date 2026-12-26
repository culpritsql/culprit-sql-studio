use super::*;
use crate::{
    diagnostic_revision::{HistoryOf, TransitionViolation},
    source_read::tests::{
        episode::{Episode, Signal, evidence},
        incident,
    },
};

type History = HistoryOf<Episode>;

/// The job failed at this minute of the server's day, in this row of its history.
fn run(number: u64) -> Moment {
    Moment::numbered(number, Some(format!("2026-10-01T03:{number:02}:00")))
}

/// Hours after the first read.
fn at(hours: i64) -> UtcInstant {
    let first = UtcInstant::parse("2026-10-01T10:00:00Z").unwrap().datetime();
    UtcInstant::from_datetime(first + chrono::TimeDelta::hours(hours)).unwrap()
}

/// The first read had these runs.
fn failed(runs: &[u64]) -> History {
    let found = in_order(runs.iter().copied().map(run).collect());
    incident(Signal::Moment).with_moments(&found, None)
}

/// A later read had these runs, and the incident goes on with the ones that are new.
fn read_again(before: &History, runs: &[u64], hours: i64) -> Option<History> {
    let found = in_order(runs.iter().copied().map(run).collect());
    let later = before.moments.as_ref().unwrap().later(&found);
    let mut next = before.can_happen_again(&before.scope, &at(hours)).then(|| before.clone())?;
    next.happen_again(later, &at(hours), &evidence("later")).ok()?;
    Some(next)
}

fn counted(history: &History) -> (u32, &str, &str) {
    let moments = history.moments.as_ref().unwrap();
    (moments.times, &moments.first.mark[18..], &moments.last.mark[18..])
}

#[test]
fn it_is_over_from_the_start_and_says_when_it_happened() {
    let once = failed(&[12]);
    assert_eq!(once.lifecycle, DiagnosticLifecycle::Happened);
    assert!(once.lifecycle.has_ended() && once.moments_are_consistent());
    assert_eq!(counted(&once), (1, "12", "12"));
    let time = Some(MomentTime::OfServer("2026-10-01T03:12:00".into()));
    assert_eq!(once.moments.unwrap().first.at, time, "the server doesn't say in which time zone");
    // Only a trouble that was a moment has one, and it always has it.
    assert!(!incident(Signal::Moment).moments_are_consistent());
    assert!(incident(Signal::Waits).moments_are_consistent());
    assert!(!incident(Signal::Waits).with_moments(&[run(12)], None).moments_are_consistent());
}

#[test]
fn the_same_time_read_once_more_is_no_further_time() {
    let once = failed(&[12]);
    let known = once.moments.as_ref().unwrap();
    assert!(known.later(&[run(12)]).is_empty());
    assert!(known.later(&[run(3), run(12)]).is_empty(), "an earlier one that comes to light late isn't a new one");
    assert_eq!(read_again(&once, &[12], 1), None);
}

#[test]
fn the_next_time_is_counted_with_the_first_and_the_last_one() {
    let once = failed(&[12]);
    let again = read_again(&once, &[12, 31, 14, 31], 1).unwrap();
    assert_eq!(counted(&again), (3, "12", "31"), "one row that comes twice counts once");
    assert_eq!((again.id.as_str(), &again.first, &again.last_seen_at), (once.id.as_str(), &once.first, &at(1)));
    assert_eq!(again.latest, evidence("later"));
    assert_eq!(once.check_successor(&again), Ok(()));
    assert_eq!(counted(&failed(&[14, 12])), (2, "12", "14"), "a first read can show several");
}

#[test]
fn after_two_days_without_it_the_next_time_has_an_incident_of_its_own() {
    let once = failed(&[12]);
    assert!(read_again(&once, &[14], HOURS_TO_COME_BACK).is_some());
    assert_eq!(read_again(&once, &[14], HOURS_TO_COME_BACK + 1), None);
    // Two days count from the last time, not from the first one.
    let again = read_again(&once, &[14], HOURS_TO_COME_BACK).unwrap();
    assert!(again.can_happen_again(&again.scope, &at(HOURS_TO_COME_BACK * 2)));

    let next = after(&once, &[14, 15]);
    assert_eq!((counted(&next), next.moments_are_consistent()), ((2, "14", "15"), true));
    let known = EarlierMoments { id: once.id.clone(), last: run(12) };
    assert_eq!(next.moments_before(), Some(&known), "it says when it had happened before that");
    let changed = |change: &dyn Fn(&mut EarlierMoments)| {
        let mut next = next.clone();
        change(next.moments.as_mut().unwrap().before.as_mut().unwrap());
        next
    };
    assert!(!changed(&|before| before.id.clone_from(&next.id)).moments_are_consistent());
    assert!(!changed(&|before| before.id = "earlier".into()).moments_are_consistent());
    assert!(!changed(&|before| before.last = run(14)).moments_are_consistent(), "that is no earlier time");
    let forgot = changed(&|before| before.last = run(11));
    assert_eq!(next.check_successor(&forgot), Err(TransitionViolation::Recurrence), "nobody takes it back");
}

/// The incident of these runs, which are so much later than those of `earlier`.
fn after(earlier: &History, runs: &[u64]) -> History {
    let found = in_order(runs.iter().copied().map(run).collect());
    let id = culprit_model::Digest::sha256(b"next").into_string();
    History { id, ..incident(Signal::Moment) }.with_moments(&found, Some(earlier))
}

#[test]
fn a_new_incident_speaks_for_a_job_only_if_it_knows_the_earlier_one() {
    let once = failed(&[12]);
    let next = after(&once, &[14]);
    assert!(next.takes_over_from(&once, false));
    // It goes by an older state of the earlier one, which had counted on in the meantime.
    assert!(!next.takes_over_from(&failed(&[12, 13]), false) && !next.takes_over_from(&failed(&[12, 13]), true));
    let without = History { moments: failed(&[14]).moments, ..next.clone() };
    assert!(!without.takes_over_from(&once, false));
    assert!(without.takes_over_from(&once, true), "the history was lost, and the failure is told all the same");
    assert!(!once.takes_over_from(&once, true), "a step of the same incident has rules of its own");
    let waits = History { id: next.id, ..incident(Signal::Waits) };
    assert!(!waits.takes_over_from(&incident(Signal::Waits), true));
}

#[test]
fn only_a_new_sample_with_a_later_time_can_count_on() {
    let once = failed(&[12]);
    let again = read_again(&once, &[14], 1).unwrap();
    let changed = |change: &dyn Fn(&mut Moments)| {
        let mut next = again.clone();
        change(next.moments.as_mut().unwrap());
        once.check_successor(&next)
    };
    let refused = Err(TransitionViolation::Recurrence);
    assert_eq!(changed(&|next| next.first = run(3)), refused);
    assert_eq!(changed(&|next| next.last = run(12)), refused, "a further time without a time");
    assert_eq!(changed(&|next| next.times = 1), refused);
    let without_a_sample = History { latest: once.latest.clone(), last_seen_at: once.last_seen_at.clone(), ..again };
    assert_eq!(once.check_successor(&without_a_sample), refused);
}

#[test]
fn a_time_that_the_server_lost_hides_no_later_one() {
    let lost = [None, Some(""), Some("unknown"), Some("2026-10-01 03:12:00 a zone with a far too long name")]
        .map(Moment::on_the_servers_clock);
    for moment in &lost {
        assert!(moment.is_valid() && moment.at.is_none());
        assert!(moment.mark < Moment::on_the_servers_clock(Some("2026-10-01 03:12:00")).mark);
        assert!(moment.mark < Moment::at(&at(0)).mark && moment.mark < run(0).mark);
    }
    // The name of a time zone says too little to compare the time with another one, so it's still the server's.
    let zoned = Moment::on_the_servers_clock(Some("2026-10-01 03:12:00.123 CET"));
    assert_eq!(zoned.at, Some(MomentTime::OfServer("2026-10-01 03:12:00.123".into())));
    assert!(zoned.is_valid() && zoned.mark < Moment::on_the_servers_clock(Some("2026-10-01 03:12:01.000 CET")).mark);
    // The spelling of a time is the server's, but the mark is always the same.
    let marks = ["2026-10-01T03:12:00Z", "2026-10-01T03:12:00.000Z", "2026-10-01T05:12:00+02:00"]
        .map(|time| Moment::at(&UtcInstant::parse(time).unwrap()).mark);
    assert!(marks.iter().all(|mark| *mark == marks[0]), "{marks:?}");
    assert!(run(9).mark < run(10).mark && run(99).mark < run(100).mark);
}

/// The scope of this run of the server.
fn started(before: &History, epoch: &str) -> History {
    let member = culprit_model::SharedResourceIdentity {
        engine: before.scope.target.engine(),
        kind: culprit_model::SharedResourceKind::Instance,
        namespace: culprit_model::NativeIdentity::new("server"),
        native: culprit_model::NativeIdentity::new("one"),
    };
    let partition = crate::SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch.into()) };
    let mut history = before.clone();
    (history.scope.partition, history.scope.native_epoch) = (partition, Some(epoch.into()));
    history
}

#[test]
fn a_restart_of_the_server_makes_no_old_time_new() {
    let before = started(&failed(&[12]), "monday");
    let after = started(&before, "tuesday").scope;
    assert!(before.is_known_in(&after));
    assert!(!before.can_happen_again(&after, &at(1)), "a new time after the restart has an incident of its own");
    // Whatever lasts can't outlive the server that it happened in.
    let waits = started(&incident(Signal::Waits), "monday");
    assert!(waits.is_known_in(&waits.scope) && !waits.is_known_in(&after));
    // Without a name nobody knows whether it's the same server.
    let mut unnamed = after;
    unnamed.partition = crate::SourcePartition::InstanceLocal { member: None, epoch: Some("tuesday".into()) };
    assert!(!before.is_known_in(&unnamed));
}

#[test]
fn of_two_incidents_about_the_same_job_the_one_with_the_later_time_speaks() {
    let old = failed(&[12]);
    let new = after(&old, &[14]);
    assert_eq!((new.happened_after(&old), old.happened_after(&new)), (Some(true), Some(false)));
    assert_eq!(old.happened_after(&old), None, "an incident isn't after itself");
    assert_eq!(incident(Signal::Waits).happened_after(&old), None);
}
