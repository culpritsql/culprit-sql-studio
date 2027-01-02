use super::*;
use crate::{
    DiagnosticLifecycle,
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
    next.happen_again((later, false), &at(hours), &evidence("later")).ok()?;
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
    assert!(once.lifecycle.has_ended() && once.lifecycle.is_moment() && once.moments_are_consistent());
    assert!(!incident(Signal::Waits).lifecycle.is_moment());
    assert_eq!(counted(&once), (1, "12", "12"));
    let time = Some(MomentTime::OfServer("2026-10-01T03:12:00".into()));
    assert_eq!(once.moments.unwrap().first.at, time, "the server doesn't say in which time zone");
    // Only a trouble that was a moment has one, and it always has it.
    assert!(!incident(Signal::Moment).moments_are_consistent());
    assert!(incident(Signal::Waits).moments_are_consistent());
    assert!(!incident(Signal::Waits).with_moments(&[run(12)], None).moments_are_consistent());
}

#[test]
fn it_is_filed_under_the_time_at_which_it_happened_if_that_is_known() {
    let on = |found: &[Moment]| incident(Signal::Moment).with_moments(found, None);
    let read = incident(Signal::Moment);
    let read = [read.first_seen_at, read.last_seen_at];
    let before = |hours: i64| UtcInstant::from_datetime(read[0].datetime() - chrono::TimeDelta::hours(hours)).unwrap();
    // After an outage, a read shows what happened hours ago.
    let late = on(&[Moment::at(&before(5)), Moment::at(&before(2))]);
    assert_eq!(late.seen(), [before(5), before(2)]);
    assert_eq!([&late.first_seen_at, &late.last_seen_at], [&read[0], &read[1]], "when Culprit saw it stays as it was");
    assert_eq!(on(&[run(12)]).seen(), read, "the server's own time says nothing about UTC");
    assert_eq!(on(&[Moment::at(&before(-1))]).seen(), [read[1].clone(), read[1].clone()], "its clock is ahead");
    assert_eq!(incident(Signal::Waits).seen(), read);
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
    assert_eq!(read_again(&again, &[40], 1), None, "the same row can't show one time more");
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
    // Whoever has told about the one before can tell that it's the same job.
    let trouble = once.trouble_key().unwrap();
    assert!(trouble.is_some() && next.trouble_key().unwrap() == trouble);
    assert_eq!(incident(Signal::Waits).trouble_key().unwrap(), None);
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

/// Otherwise an incident would say one day that it has every time, although nobody could know it before.
#[test]
fn what_an_incident_may_lack_stays_open() {
    let moments = |since: Option<&MomentTime>, has_gap, times| {
        let known = failed(&[12]).moments.unwrap();
        Moments { times, last: run(11 + u64::from(times)), has_gap, read_back_to: since.cloned(), ..known }
    };
    let on_the_servers_clock = [1, 2].map(|minute| run(minute).at.unwrap());
    for [early, late] in [[1, 2].map(|hours| MomentTime::Utc(at(hours))), on_the_servers_clock] {
        let becomes = |before, after| moments(before, false, 1).may_become(&moments(after, false, 2), true);
        assert!(
            becomes(None, Some(&early)) && becomes(Some(&early), Some(&early)) && becomes(Some(&early), Some(&late))
        );
        assert!(!becomes(Some(&late), Some(&early)) && !becomes(Some(&early), None));
    }
    let gap = |before, after| moments(None, before, 1).may_become(&moments(None, after, 2), true);
    assert_eq!([gap(false, false), gap(false, true), gap(true, true), gap(true, false)], [true, true, true, false]);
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

#[test]
fn failures_that_count_one_by_one_count_at_the_same_time_too_and_none_counts_twice() {
    let failed = |times: &[i64]| one_by_one(times.iter().map(|hour| Moment::at(&at(*hour))).collect());
    let first = failed(&[1, 0, 1, 1]);
    assert_eq!(first.len(), 4);
    assert!(first.windows(2).all(|pair| pair[0].mark < pair[1].mark));
    let known = Moments::of(&first).unwrap();
    // The next read has the same ones in other places, because newer rows came before them.
    assert!(known.later(&failed(&[1, 1, 1, 0])).is_empty());
    assert_eq!(known.later(&failed(&[2, 1, 1, 1, 0, 2])).len(), 2);
    assert_eq!(known.later(&failed(&[1, 1, 1, 1])).len(), 1, "the first read ended in the middle of that second");
    let moments = |often| of_rows([1, 0, 1, 1].map(|hour| Moment::at(&at(hour))).to_vec(), often).len();
    assert_eq!(
        (moments(None), moments(Some(Often::new(2, 1)))),
        (2, 4),
        "one moment has three rows, or each row its own"
    );
}

#[test]
fn what_was_long_over_when_culprit_first_read_of_it_opens_no_incident_if_a_report_shows_it() {
    let read_at = at(HOURS_TO_COME_BACK);
    let ago = |hours: i64| Moment::at(&at(HOURS_TO_COME_BACK - hours));
    let found = [ago(100), ago(HOURS_TO_COME_BACK + 1), ago(HOURS_TO_COME_BACK), ago(1)];
    let told = |signal: Signal, found: &[Moment]| news(found, signal.old_moment(), &read_at).len();
    assert_eq!(told(Signal::Moment, &found), 2);
    assert_eq!(told(Signal::Moment, &found[..2]), 0);
    assert_eq!(told(Signal::LostMoment, &found), 4, "nothing else would tell about it");
    assert_eq!(told(Signal::LostMoment, &found[..1]), 1);
}

/// The server's clock can be up to half a day behind UTC, so a time without its zone is old only after that.
#[test]
fn a_time_without_its_zone_counts_as_old_only_if_it_is_in_every_zone() {
    let read_at = UtcInstant::parse("2026-10-04T12:00:00Z").unwrap();
    for (time, is_old) in [
        ("2026-10-01T23:59:59", true),
        ("2026-10-02T00:00:00", false),
        ("2026-10-02T12:00:00", false),
        ("2026-10-02T13:59:59+02:00", true),
        ("2026-10-02T14:00:00+02:00", false),
    ] {
        assert_eq!(Moment::on_the_servers_clock(Some(time)).is_long_over(&read_at), is_old, "{time}");
    }
    assert!(!Moment::numbered(7, None).is_long_over(&read_at), "nobody knows when it was");
}

/// The server has one number for all of them. It has grown between two reads, and nobody knows when exactly.
#[test]
fn what_the_server_only_counts_happened_between_two_reads() {
    let clock = |time: &str| format!("2026-10-01T{time}:00Z");
    let between = |after: &str, until: &str| Moment::between(&clock(after), &clock(until)).unwrap();
    let (first, next) = (between("03:10", "03:15"), between("03:20", "03:25"));
    assert!(first.is_valid() && !between("03:15", "03:10").is_valid());

    let once = incident(Signal::LostMoment).with_moments(&in_order(vec![first.clone()]), None);
    assert!(once.moments_are_consistent());
    let known = once.moments.as_ref().unwrap();
    assert!(known.later(std::slice::from_ref(&first)).is_empty(), "the same two reads say nothing new");
    assert_eq!(known.later(&[first, next.clone()]), [next]);
    assert_eq!(
        once.seen().map(|at| at.canonical()),
        ["03:10", "03:15"].map(|time| { UtcInstant::parse(&clock(time)).unwrap().canonical() })
    );
}

#[test]
fn the_times_of_an_incident_fit_their_number_and_come_after_the_incident_before() {
    let valid = |change: fn(&mut Moments)| {
        let mut moments = Moments::of(&[run(3), run(5)]).unwrap();
        moments.read_back_to = Some(MomentTime::OfServer("2026-10-01T02:00:00".into()));
        change(&mut moments);
        moments.is_valid()
    };
    assert!(valid(|_| {}));
    assert!(!valid(|moments| moments.first.mark.clear()));
    assert!(!valid(|moments| moments.last.at = Some(MomentTime::OfServer("at night".into()))));
    assert!(!valid(|moments| moments.read_back_to = Some(MomentTime::OfServer("at night".into()))));
    assert!(!valid(|moments| moments.times = 0));
    assert!(!valid(|moments| moments.times = 1), "it happened at two times");
    assert!(!valid(|moments| moments.last = moments.first.clone()), "it happened twice at one time");
    let after = |id: &str, last| {
        let before = Some(EarlierMoments { id: id.into(), last });
        Moments { before, ..Moments::of(&[run(3)]).unwrap() }.is_valid()
    };
    let id = "a".repeat(64);
    assert!(after(&id, run(2)) && !after("a", run(2)));
    assert!(!after(&id, run(3)), "the same time can't be in both");
    assert!(!after(&id, Moment { at: Some(MomentTime::OfServer("at night".into())), ..run(2) }));
}
