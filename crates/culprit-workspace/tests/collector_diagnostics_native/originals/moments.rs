//! What was over before anybody read about it: an incident says when it happened, counts the next times, and never stays
//! open.
use super::*;
use crate::capture_fixtures::MssqlFact;
use culprit_core::{ObservationBody, telemetry::DiagnosticEpisode};
use culprit_model::UtcInstant;
use culprit_protocol::diagnostic_revision::{MomentTime, Moments};

const FIRST: &str = "2020-01-01T10:30:00.003";

/// The server ran out of memory at these times. Its list has them in these places.
fn out_of_memory(at: &[(u32, &str)], observed_until: &str) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, rows) = diagnostic_original_evidence(Case::Memory);
    let rows: Vec<_> = at
        .iter()
        .map(|(position, time)| {
            let mut record = rows[0].clone();
            let TelemetryRecord::Operational(row) = &mut record else { panic!("an operational row") };
            let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlOutOfMemory(failure))) = &mut row.body else {
                panic!("a row about memory")
            };
            (failure.position, failure.event_time_without_offset) = (*position, (*time).into());
            row.key = failure.key().unwrap();
            record
        })
        .collect();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    snapshot.records = rows.len() as u32;
    snapshot.sources[0] = StateSourceCoverage::observed(snapshot.sources[0].source.clone(), rows.len() as u32, true);
    let until = chrono::DateTime::parse_from_rfc3339(observed_until).unwrap();
    snapshot.observed_from = (until - chrono::Duration::seconds(1)).to_rfc3339();
    snapshot.observed_until = until.to_rfc3339();
    (source, rows)
}

pub(super) fn moments(episode: &DiagnosticEpisode) -> &Moments {
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Happened);
    assert!(episode.is_valid() && episode.recovery.is_none());
    episode.moments.as_ref().expect("an incident about a moment says when it was")
}

pub(super) fn counted(episode: &DiagnosticEpisode) -> (u32, &str, &str) {
    let moments = moments(episode);
    (moments.times, &moments.first.mark, &moments.last.mark)
}

/// The incident of the times before, and the last of them.
pub(super) fn before(episode: &DiagnosticEpisode) -> Option<(&str, &str)> {
    moments(episode).before.as_ref().map(|before| (before.id.as_str(), before.last.mark.as_str()))
}

pub(super) fn only(update: &DiagnosticObservationUpdate) -> &DiagnosticEpisode {
    assert!(update.refusals.is_empty(), "{:?}", update.refusals);
    let [revision] = &update.revisions[..] else { panic!("{} revisions", update.revisions.len()) };
    &revision.episode
}

#[test]
fn a_time_that_the_server_still_lists_says_nothing_new_and_a_later_one_counts_on() {
    let (source, rows) = out_of_memory(&[(0, FIRST)], "2020-01-01T12:00:01Z");
    let first = observe(&source, &rows, None, "first");
    let opened = only(&first).clone();
    assert_eq!(counted(&opened), (1, FIRST, FIRST));
    assert_eq!(moments(&opened).first.at, Some(MomentTime::OfServer(FIRST.into())));

    // The next read lists it in another place, because a newer row came before it.
    let (source, rows) = out_of_memory(&[(3, FIRST)], "2020-01-01T12:05:01Z");
    let same = observe(&source, &rows, Some(&first.checkpoint), "same");
    assert!(same.revisions.is_empty(), "the same one read once more");
    assert_eq!(same.checkpoint.episodes, first.checkpoint.episodes);

    let last = "2020-01-01T12:07:00.123";
    let (source, rows) =
        out_of_memory(&[(0, last), (1, "2020-01-01T12:06:00.000"), (2, FIRST)], "2020-01-01T12:10:01Z");
    let again = observe(&source, &rows, Some(&same.checkpoint), "again");
    let episode = only(&again);
    assert_eq!((&episode.id, &episode.first), (&opened.id, &opened.first));
    assert_eq!(counted(episode), (3, FIRST, last));
    assert_eq!(episode.latest.native_key, rows[0].native_identity(), "the last time is the one that is shown");
    assert!(episode.original_observation_matches(&source, &rows[0]));

    // The server's list is empty again. Nothing about what happened changes.
    let (source, rows) = out_of_memory(&[], "2020-01-01T12:15:01Z");
    let empty = observe(&source, &rows, Some(&again.checkpoint), "empty");
    assert!(empty.revisions.is_empty() && empty.refusals.is_empty());
}

/// The server keeps more of them than one read takes, and it doesn't say in which time zone.
#[test]
fn a_list_that_is_cut_on_the_servers_clock_never_looks_complete() {
    use culprit_model::coverage::UnreadLog;
    let last = "2020-01-01T11:00:00.003";
    let cut_at = |time: &str, until: &str| {
        let (mut source, rows) = out_of_memory(&[(0, last), (1, time)], until);
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
        let unread = UnreadLog::BeforeOnTheServersClock { time: time.into() };
        snapshot.sources[0] = snapshot.sources[0].clone().with_unread_log(Some(unread));
        (source, rows)
    };
    let (source, rows) = cut_at(FIRST, "2020-01-01T12:00:01Z");
    let update = observe(&source, &rows, None, "cut");
    let known = moments(only(&update));
    assert_eq!((known.times, &known.read_back_to), (2, &Some(MomentTime::OfServer(FIRST.into()))));
    let words: Vec<_> = culprit_checks::moments::happened(known).iter().map(|words| words.render()).collect();
    assert!(words[0].starts_with("This happened at least 2 times between "), "{words:?}");
    assert!(words[1].contains(FIRST) && words[1].contains("on the server's clock"), "{words:?}");
    // The next read goes back to one that is known.
    let (source, rows) = cut_at(last, "2020-01-01T12:05:01Z");
    let same = observe(&source, &rows, Some(&update.checkpoint), "cut-at-a-known-one");
    assert!(same.revisions.is_empty() && same.refusals.is_empty());
}

#[test]
fn a_first_read_that_shows_several_times_is_one_incident() {
    let last = "2020-01-01T11:00:00.003";
    let (source, rows) = out_of_memory(&[(0, last), (1, FIRST)], "2020-01-01T12:00:01Z");
    let update = observe(&source, &rows, None, "several");
    assert_eq!(counted(only(&update)), (2, FIRST, last));
}

/// The server's list still has it, and the report shows it from there. This server doesn't say in which time zone it wrote
/// the time, so it counts as old only if it's older than two days in every zone.
#[test]
fn what_was_long_over_at_the_first_read_opens_no_incident() {
    const READ_AT: &str = "2020-01-01T12:00:01Z";
    let old = "2019-12-29T23:00:00.000";
    let (source, rows) = out_of_memory(&[(0, old)], READ_AT);
    let first = observe(&source, &rows, None, "only-an-old-one");
    assert!(first.revisions.is_empty() && first.refusals.is_empty());
    assert!(first.checkpoint.episodes.is_empty());

    let (source, rows) = out_of_memory(&[(0, FIRST), (1, old)], READ_AT);
    for checkpoint in [None, Some(&first.checkpoint)] {
        let update = observe(&source, &rows, checkpoint, "an-old-one-and-a-new-one");
        assert_eq!(counted(only(&update)), (1, FIRST, FIRST), "the old one isn't counted either");
        assert_eq!(before(only(&update)), None);
    }

    let maybe = "2019-12-30T01:00:00.000";
    let (source, rows) = out_of_memory(&[(0, maybe)], READ_AT);
    let update = observe(&source, &rows, None, "two-days-ago-in-the-last-zone");
    assert_eq!(counted(only(&update)), (1, maybe, maybe));
}

#[test]
fn more_than_two_days_later_it_is_a_new_incident_that_names_the_old_one() {
    let (source, rows) = out_of_memory(&[(0, FIRST)], "2020-01-01T12:00:01Z");
    let first = observe(&source, &rows, None, "first");
    let opened = only(&first).clone();
    let later = "2020-01-03T12:30:00.000";
    let (source, rows) = out_of_memory(&[(0, later), (1, FIRST)], "2020-01-03T12:31:00Z");
    let update = observe(&source, &rows, Some(&first.checkpoint), "later");
    let new = only(&update);
    assert_eq!(counted(new), (1, later, later), "the time that was known already isn't counted again");
    assert_ne!(new.id, opened.id);
    assert_eq!(before(new), Some((opened.id.as_str(), FIRST)));
    // From now on only the new one speaks for this trouble.
    assert_eq!(new.original_group_key().unwrap(), opened.original_group_key().unwrap());
    let (source, rows) = out_of_memory(&[(0, "2020-01-03T13:00:00.000"), (1, later)], "2020-01-03T13:01:00Z");
    let next = observe(&source, &rows, Some(&update.checkpoint), "next");
    assert_eq!((&only(&next).id, counted(only(&next)).0), (&new.id, 2));
}

#[test]
fn a_restart_of_the_server_reports_nothing_that_was_known_already() {
    let (source, rows) = out_of_memory(&[(0, FIRST)], "2020-01-01T12:00:01Z");
    let first = observe(&source, &rows, None, "before-the-restart");
    let opened = only(&first).clone();
    let (source, rows) = after_a_restart(&[(0, FIRST)], "2020-01-01T12:05:01Z");
    let known = observe(&source, &rows, Some(&first.checkpoint), "after-the-restart");
    assert!(known.revisions.is_empty() && known.refusals.is_empty());

    let later = "2020-01-01T12:08:00.000";
    let (source, rows) = after_a_restart(&[(0, later), (1, FIRST)], "2020-01-01T12:10:01Z");
    let update = observe(&source, &rows, Some(&known.checkpoint), "a-new-one-after-the-restart");
    let new = only(&update);
    assert_eq!((counted(new), before(new)), ((1, later, later), Some((opened.id.as_str(), FIRST))));
}

fn after_a_restart(at: &[(u32, &str)], until: &str) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, rows) = out_of_memory(at, until);
    let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!("a shared read") };
    *epoch = Some(digest(b"another run of the server"));
    (source, rows)
}

/// Each diagnosis goes into the archive before the next read, so the known incident comes back from there.
#[tokio::test]
async fn the_archive_takes_each_further_time_and_the_incident_that_comes_after_it() {
    let mut history = history_reconciliation::History::new().await;
    let mut read = async |(source, records): (CollectionDescription, Vec<TelemetryRecord>)| {
        let (_, _, revisions) = history.process(Frame { source, records }).await;
        assert!(revisions.len() <= 1, "{} revisions", revisions.len());
        revisions.into_iter().next().map(|revision| revision.episode)
    };
    let first = read(out_of_memory(&[(0, FIRST)], "2020-01-01T12:00:01Z")).await.expect("the first time");
    assert_eq!((counted(&first), first.revision.get()), ((1, FIRST, FIRST), 1));
    assert!(read(out_of_memory(&[(0, FIRST)], "2020-01-01T12:05:01Z")).await.is_none(), "the same one once more");

    let second = "2020-01-01T12:07:00.123";
    let again = read(out_of_memory(&[(0, second), (1, FIRST)], "2020-01-01T12:10:01Z")).await.expect("the second time");
    assert_eq!((&again.id, counted(&again), again.revision.get()), (&first.id, (2, FIRST, second), 2));

    let third = "2020-01-03T13:00:00.000";
    let later = read(out_of_memory(&[(0, third), (1, second)], "2020-01-03T13:01:00Z")).await.expect("two days later");
    assert_ne!(later.id, first.id);
    assert_eq!((counted(&later), before(&later)), ((1, third, third), Some((first.id.as_str(), second))));

    assert!(read(after_a_restart(&[(0, third)], "2020-01-03T13:06:00Z")).await.is_none(), "known before the restart");
    let fourth = "2020-01-03T13:09:00.000";
    let restarted = read(after_a_restart(&[(0, fourth), (1, third)], "2020-01-03T13:11:00Z")).await.expect("a new one");
    assert_eq!((counted(&restarted), before(&restarted)), ((1, fourth, fourth), Some((later.id.as_str(), third))));
}

/// The rows of a server's log with the time of each, and the place in which this read has them.
fn logged(
    case: Case,
    second: u32,
    change: impl Fn(&mut MssqlFactRow),
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut rows) = diagnostic_original_evidence(case);
    source_at(&mut source, second);
    for record in &mut rows {
        let TelemetryRecord::Operational(row) = record else { panic!("an operational row") };
        let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlExtendedEvent(event))) = &mut row.body else {
            panic!("an event")
        };
        change(event);
        row.key = event.key().unwrap();
    }
    (source, rows)
}
type MssqlFactRow = culprit_mssql_portable::plan::MssqlExtendedEventObservation;

/// The server ran out of memory at these times, as its event files say it. `since` is how far one read got back in them.
fn logged_shortage(times: &[&str], since: Option<&str>, second: u32) -> (CollectionDescription, Vec<TelemetryRecord>) {
    logged_errors((701, 17), times, since, second)
}

fn logged_errors(
    (number, severity): (u32, u8),
    times: &[&str],
    since: Option<&str>,
    second: u32,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    use culprit_model::coverage::UnreadLog;
    use culprit_mssql_portable::plan::MssqlExtendedEventKind::ErrorReported;
    let (mut source, rows) = logged(Case::MssqlExtendedEvent, second, |_| {});
    let rows: Vec<_> = times
        .iter()
        .enumerate()
        .map(|(position, time)| {
            let mut record = rows[0].clone();
            let TelemetryRecord::Operational(row) = &mut record else { panic!("an operational row") };
            let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlExtendedEvent(event))) = &mut row.body else {
                panic!("an event")
            };
            event.kind = ErrorReported { number, severity, state: 123, intercepted: None, user_defined: None };
            event.position = position as u32;
            (event.timestamp, event.timestamp_utc) = (Some((*time).into()), Some((*time).into()));
            row.key = event.key().unwrap();
            record
        })
        .collect();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    snapshot.records = rows.len() as u32;
    let read = StateSourceCoverage::observed(snapshot.sources[0].source.clone(), rows.len() as u32, true);
    snapshot.sources[0] = read.with_unread_log(since.map(|time| UnreadLog::Before { time: time.into() }));
    (source, rows)
}

fn at_minute(minute: u32) -> String {
    format!("2020-01-01T03:{minute:02}:00.000000000Z")
}

/// A read takes only the newest failures of a log that is too long for it. How often it happened must not look complete
/// then, and an incident says since when it is.
#[test]
fn a_flood_between_two_reads_counts_only_what_was_read_and_says_that_older_ones_may_be_missing() {
    let said = |episode: &DiagnosticEpisode| {
        let since = moments(episode).read_back_to.as_ref().map(|since| match since {
            MomentTime::Utc(since) => since.canonical(),
            other => panic!("this log has its times in UTC: {other:?}"),
        });
        let words = culprit_checks::moments::happened(moments(episode));
        (moments(episode).times, since, words.iter().map(|words| words.render()).collect::<Vec<_>>().join(" "))
    };
    let (source, rows) = logged_shortage(&[&at_minute(1), &at_minute(2)], None, 0);
    let first = observe(&source, &rows, None, "whole-log");
    assert_eq!((said(only(&first)).0, said(only(&first)).1), (2, None));

    // The next read stops at one that is known, so none in between can be missing.
    let (source, rows) = logged_shortage(&[&at_minute(2), &at_minute(3)], Some(&at_minute(2)), 2);
    let next = observe(&source, &rows, Some(&first.checkpoint), "back-to-a-known-one");
    assert_eq!((said(only(&next)).0, said(only(&next)).1), (3, None));
    let same = observe(&source, &rows, Some(&next.checkpoint), "the-same-ones");
    assert!(same.revisions.is_empty() && same.refusals.is_empty(), "the same failures are one incident and one count");

    let (source, rows) = logged_shortage(&[&at_minute(20), &at_minute(21)], Some(&at_minute(20)), 4);
    let flood = observe(&source, &rows, Some(&same.checkpoint), "a-flood");
    let (times, since, words) = said(only(&flood));
    assert_eq!((times, since), (5, Some(at_minute(20))));
    assert!(words.starts_with("This happened at least 5 times between "), "{words}");
    assert!(words.contains("it may have happened more often before that"), "{words}");
    assert_eq!(only(&flood).id, only(&first).id);

    // It stays open what happened before the flood, also when the later reads are whole again.
    let (source, rows) = logged_shortage(&[&at_minute(21), &at_minute(22)], None, 6);
    let after = observe(&source, &rows, Some(&flood.checkpoint), "after-the-flood");
    assert_eq!((said(only(&after)).0, said(only(&after)).1), (6, Some(at_minute(20))));

    let (source, rows) = logged_shortage(&[&at_minute(20), &at_minute(21)], Some(&at_minute(20)), 8);
    let opened = observe(&source, &rows, None, "a-first-read-in-a-flood");
    assert_eq!((said(only(&opened)).0, said(only(&opened)).1), (2, Some(at_minute(20))));
}

/// Every busy server closes a connection now and then, because its client is gone. That says something only when it goes on.
/// A read goes on where the last one ended, so each of them can bring only a few.
#[test]
fn five_errors_within_an_hour_open_one_incident_however_many_reads_bring_them() {
    let closed = |minutes: &[u32], second| {
        let times: Vec<_> = minutes.iter().map(|minute| at_minute(*minute)).collect();
        let times: Vec<_> = times.iter().map(String::as_str).collect();
        logged_errors((4014, 20), &times, None, second)
    };
    let mut before = None;
    // The second read shows two of the first one again. They stay two.
    for (second, minutes) in [(0, &[1, 2][..]), (2, &[1, 2, 11]), (4, &[21])] {
        let (source, rows) = closed(minutes, second);
        let update = observe(&source, &rows, before.as_ref(), &format!("few-{second}"));
        assert!(update.revisions.is_empty() && update.refusals.is_empty(), "{minutes:?}");
        before = Some(update.checkpoint);
    }
    let (source, rows) = closed(&[31], 6);
    let fifth = observe(&source, &rows, before.as_ref(), "the-fifth");
    let opened = only(&fifth);
    assert_eq!(counted(opened).0, 5);
    assert_eq!(moments(opened).first.at, Some(MomentTime::Utc(UtcInstant::parse(&at_minute(1)).unwrap())));
    let (source, rows) = closed(&[31, 41], 8);
    let sixth = observe(&source, &rows, Some(&fifth.checkpoint), "the-sixth");
    assert_eq!((&only(&sixth).id, counted(only(&sixth)).0), (&opened.id, 6));
}

/// A collector that starts again knows no failure of the log. Its first read brings the newest ones and the later reads those
/// before them, so what was told long ago comes back in parts.
#[test]
fn a_collector_that_starts_again_tells_nothing_twice_while_it_reads_the_log_anew() {
    let all: Vec<_> = (1..=6).map(at_minute).collect();
    let all: Vec<_> = all.iter().map(String::as_str).collect();
    for errors in [(701, 17), (4014, 20)] {
        let (source, rows) = logged_errors(errors, &all[..5], None, 0);
        let first = observe(&source, &rows, None, "before-the-start");
        assert_eq!(counted(only(&first)).0, 5);
        let mut before = first.checkpoint.clone();
        for (second, unread) in [(2, 3), (4, 1), (6, 0)] {
            let since = (unread > 0).then_some(all[unread]);
            let (source, rows) = logged_errors(errors, &all[unread..5], since, second);
            let update = observe(&source, &rows, Some(&before), &format!("anew-{second}"));
            assert!(update.revisions.is_empty() && update.refusals.is_empty(), "{errors:?}: {unread} unread");
            before = update.checkpoint;
        }
        let (source, rows) = logged_errors(errors, &all, None, 8);
        let next = observe(&source, &rows, Some(&before), "one-more");
        assert_eq!((&only(&next).id, counted(only(&next)).0), (&only(&first).id, 6));
    }
}

/// In a flood the newest failures come first, and the ones before them need another read.
#[test]
fn five_errors_open_an_incident_also_if_the_newest_of_them_were_read_first() {
    let all: Vec<_> = (1..=5).map(at_minute).collect();
    let all: Vec<_> = all.iter().map(String::as_str).collect();
    let (source, rows) = logged_errors((4014, 20), &all[3..], Some(all[3]), 0);
    let newest = observe(&source, &rows, None, "the-newest");
    assert!(newest.revisions.is_empty() && newest.refusals.is_empty());
    let (source, rows) = logged_errors((4014, 20), &all, None, 2);
    let whole = observe(&source, &rows, Some(&newest.checkpoint), "the-ones-before");
    assert_eq!(counted(only(&whole)).0, 5);
}

#[test]
fn five_errors_in_a_day_open_no_incident() {
    let times: Vec<_> =
        [6, 9, 12, 15, 18].iter().map(|hour| format!("2019-12-31T{hour:02}:00:00.000000000Z")).collect();
    let times: Vec<_> = times.iter().map(String::as_str).collect();
    let (source, rows) = logged_errors((4014, 20), &times, None, 0);
    let whole = observe(&source, &rows, None, "one-read");
    assert!(whole.revisions.is_empty() && whole.refusals.is_empty());
    let mut before = None;
    for (at, time) in times.iter().enumerate() {
        let (source, rows) = logged_errors((4014, 20), &[time], None, at as u32 * 2);
        let update = observe(&source, &rows, before.as_ref(), &format!("read-{at}"));
        assert!(update.revisions.is_empty() && update.refusals.is_empty(), "{time}");
        before = Some(update.checkpoint);
    }
}

/// In each deadlock others take part, so one that is missing says nothing about how often this one happened.
#[test]
fn a_deadlock_from_a_part_of_the_log_happened_once() {
    use culprit_model::coverage::UnreadLog;
    let (mut source, rows) = logged(Case::MssqlExtendedEvent, 0, |_| {});
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    let read = snapshot.sources[0].clone();
    let unread = UnreadLog::Before { time: "2019-12-31T00:00:00.000000000Z".into() };
    snapshot.sources[0] = read.with_unread_log(Some(unread));
    let update = observe(&source, &rows, None, "a-deadlock-in-a-flood");
    let is_a_deadlock = |it: &&DiagnosticEpisode| serde_json::to_string(&it.signal).unwrap().contains("1205");
    let deadlocks: Vec<_> = update.revisions.iter().map(|it| &it.episode).filter(is_a_deadlock).collect();
    assert!(!deadlocks.is_empty());
    assert!(deadlocks.iter().all(|it| moments(it).read_back_to.is_none()));
}

#[test]
fn each_deadlock_in_a_log_is_an_incident_of_its_own_and_none_is_reported_twice() {
    use culprit_mssql_portable::plan::MssqlExtendedEventKind::DeadlockReport;
    let at = |time: &'static str| {
        move |event: &mut MssqlFactRow| {
            if matches!(event.kind, DeadlockReport { .. }) {
                (event.timestamp, event.timestamp_utc) = (Some(time.into()), Some(time.into()));
            }
        }
    };
    let deadlocks = |update: &DiagnosticObservationUpdate| {
        assert!(update.refusals.is_empty(), "{:?}", update.refusals);
        let is_one = |episode: &&DiagnosticEpisode| episode.moments.as_ref().unwrap().last.mark.contains("T03:");
        update.revisions.iter().map(|it| &it.episode).filter(is_one).cloned().collect::<Vec<_>>()
    };
    let (source, rows) = logged(Case::MssqlExtendedEvent, 0, at("2020-01-01T03:12:00.000000000Z"));
    let first = observe(&source, &rows, None, "first-deadlock");
    let [one] = &deadlocks(&first)[..] else { panic!("one deadlock") };
    let (source, rows) = logged(Case::MssqlExtendedEvent, 2, at("2020-01-01T03:12:00.000000000Z"));
    let same = observe(&source, &rows, Some(&first.checkpoint), "same-deadlock");
    assert!(deadlocks(&same).is_empty());
    // The next one is in the very same place of the read, and other people take part in it.
    let (source, rows) = logged(Case::MssqlExtendedEvent, 4, at("2020-01-01T03:40:00.000000000Z"));
    let next = observe(&source, &rows, Some(&same.checkpoint), "next-deadlock");
    let [other] = &deadlocks(&next)[..] else { panic!("one more deadlock") };
    assert_ne!(one.id, other.id);
    assert_eq!((counted(one).0, counted(other).0), (1, 1));
}
