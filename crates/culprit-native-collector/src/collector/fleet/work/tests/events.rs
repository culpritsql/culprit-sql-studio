//! A source of events names where its next read goes on, and which part of the window it couldn't cover.
use super::*;
use crate::collector::fleet::test_support::*;
use crate::collector::fleet::work::progress::Progress;
use chrono::TimeDelta;
use culprit_core::telemetry::{CollectionDescription, SourceObservation};
use culprit_model::time::SourceContinuity;
use culprit_protocol::{EventHistoryDescription, FleetGapReason, SourcePartition};

const LATE_BY_SECONDS: u32 = 180;

fn at(time: &str) -> String {
    format!("2026-11-10T{time}+00:00")
}

/// What one poll at `clock` leaves behind, if the source answers its window with these three facts.
async fn poll(
    checkpoint: Checkpoint,
    clock: &str,
    answer: impl FnOnce(&mut EventHistoryDescription),
) -> (CollectionSelection, Progress) {
    poll_beside(TimeDelta::zero(), checkpoint, clock, answer).await
}

/// The same with a server whose clock is `ahead` of the collector's.
async fn poll_beside(
    ahead: TimeDelta,
    checkpoint: Checkpoint,
    clock: &str,
    answer: impl FnOnce(&mut EventHistoryDescription),
) -> (CollectionSelection, Progress) {
    let clock = parse_time(&at(clock)).unwrap();
    let collection = ScheduledCollection::DeadlockHistory { window_seconds: 3_600, overlap_seconds: LATE_BY_SECONDS };
    let job = job(&inventory(collection));
    let (request, pending_gap) = windows::request(&job.schedule, &job.subject, &checkpoint, clock).unwrap();
    let CollectionSelection::DeadlockHistory { from, until, after } = &request.selection else { unreachable!() };
    let asked = (parse_time(from).unwrap(), parse_time(until).unwrap());
    let there = clock + ahead;
    let (from, until) = EventHistoryDescription::window_on_the_servers_clock(asked, after.is_some(), there).unwrap();
    let mut history = EventHistoryDescription {
        from: from.to_rfc3339(),
        until: until.to_rfc3339(),
        observed_at: there.to_rfc3339(),
        retained_from: None,
        read_until: None,
        next: Some("the end of this read".into()),
        history_complete: false,
        unavailable_error: None,
    };
    answer(&mut history);
    let backend = Backend::new();
    let description = CollectionDescription {
        partition: SourcePartition::Target,
        target: backend.database.lock().unwrap().clone().into(),
        source: "system_health".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::event_history(history),
    };
    *backend.description_override.lock().unwrap() = Some(description);
    let root = tempfile::tempdir().unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let captured =
        admitted(&backend).capture(&job.connection, request.clone(), &mut outbox, &CancellationToken::new()).await;
    let checkpoint = Checkpoint { pending: Some(request.clone()), pending_gap, ..checkpoint };
    let progress = checkpoint.after_capture(&job, &captured.unwrap(), clock).unwrap();
    (request.selection, progress)
}

#[tokio::test]
async fn the_next_window_covers_the_late_events_once_more_and_goes_on_from_the_same_position() {
    let (_, first) = poll(Checkpoint::default(), "12:00:00", |_| ()).await;
    assert_eq!(first.next.last_until, Some(at("11:59:50")));
    let (asked, second) = poll(first.next, "12:01:00", |history| history.next = Some("further on".into())).await;
    let expected = CollectionSelection::DeadlockHistory {
        from: at("11:56:50"),
        until: at("12:00:50"),
        after: Some("the end of this read".into()),
    };
    assert_eq!(asked, expected);
    assert_eq!(second.next.events.as_deref(), Some("further on"));
    assert!(second.durable_gaps.is_empty() && second.next.pending.is_none());
}

/// A window begins before the end of the last one. A read that stopped in that part has nothing to take back.
#[tokio::test]
async fn a_read_that_stopped_early_leaves_the_rest_to_the_next_window_and_never_goes_back() {
    let before = || Checkpoint { last_until: Some(at("11:30:00")), ..Default::default() };
    for (stopped, read_until) in [("11:40:00", "11:40:00"), ("11:28:00", "11:30:00")] {
        let (_, progress) = poll(before(), "12:00:00", |history| history.read_until = Some(at(stopped))).await;
        assert_eq!(progress.next.last_until, Some(at(read_until)));
        assert!(progress.durable_gaps.is_empty(), "the rest is still there");
        let (asked, _) = poll(progress.next, "12:01:00", |_| ()).await;
        let CollectionSelection::DeadlockHistory { from, after, .. } = asked else { unreachable!() };
        assert_eq!(parse_time(&from).unwrap(), parse_time(&at(read_until)).unwrap() - chrono::TimeDelta::minutes(3));
        assert!(after.is_some());
    }
}

/// The events that are left still count. So the read is complete, and only the time before them is a gap.
#[tokio::test]
async fn the_time_that_a_source_lost_is_a_gap_beside_the_events_that_are_left() {
    let before = Checkpoint { last_until: Some(at("11:50:00")), ..Default::default() };
    let (_, progress) = poll(before, "12:00:00", |history| history.retained_from = Some(at("11:55:00"))).await;
    let [gap] = progress.durable_gaps.as_slice() else { panic!("one gap") };
    // An event of 11:48 could still have been on its way when the last read ended.
    let lost = TelemetryRange::TimeWindow { from: at("11:47:00"), until: at("11:55:00") };
    assert_eq!((&gap.range, gap.reason), (&lost.canonical().unwrap(), FleetGapReason::NativeRetention));
    assert_eq!(progress.event_gap, Some(lost));
    assert_eq!(progress.next.last_until, Some(at("11:59:50")));
    assert!(progress.expired.is_none(), "it isn't an expired read that has to be repeated soon");
}

/// Each window begins where the last read really ended there, so nothing between two reads is left out, and none is refused.
#[tokio::test]
async fn a_server_that_is_behind_is_read_up_to_its_own_time_and_from_there_on() {
    for (behind, ends) in [
        (TimeDelta::seconds(11), ["11:59:39", "12:00:39", "12:01:39"]),
        (TimeDelta::hours(1), ["10:59:50", "11:00:50", "11:01:50"]),
        (TimeDelta::hours(3), ["08:59:50", "09:00:50", "09:01:50"]),
    ] {
        let mut checkpoint = Checkpoint::default();
        for (clock, end) in ["12:00:00", "12:01:00", "12:02:00"].into_iter().zip(ends) {
            let before = checkpoint.last_until.clone();
            let (asked, progress) = poll_beside(-behind, checkpoint, clock, |_| ()).await;
            let CollectionSelection::DeadlockHistory { from, .. } = asked else { unreachable!() };
            if let Some(before) = before {
                let overlap = TimeDelta::seconds(LATE_BY_SECONDS.into());
                assert_eq!(parse_time(&from).unwrap(), parse_time(&before).unwrap() - overlap);
            }
            assert_eq!(progress.next.last_until, Some(at(end)), "behind by {behind}");
            assert!(progress.durable_gaps.is_empty() && progress.next.pending.is_none());
            checkpoint = progress.next;
        }
    }
}

/// Its deadlocks come at once, from a time that the collector's clock doesn't have yet. The window stays on the collector's.
#[tokio::test]
async fn a_server_that_is_ahead_never_moves_the_next_window_past_the_collectors_time() {
    let ahead = TimeDelta::hours(1);
    let (_, first) = poll_beside(ahead, Checkpoint::default(), "12:00:00", |_| ()).await;
    assert_eq!(first.next.last_until, Some(at("11:59:50")));
    let (_, second) = poll_beside(ahead, first.next, "12:01:00", |history| {
        assert_eq!(history.until, at("13:00:50"));
        history.read_until = Some(at("12:58:00"));
    })
    .await;
    assert_eq!(second.next.last_until, Some(at("12:00:50")));
    assert!(second.durable_gaps.is_empty());
}

/// Both ends of a gap are on the server's clock, like the deadlocks behind it.
#[tokio::test]
async fn what_a_server_that_is_behind_lost_is_a_gap_in_its_own_time() {
    let behind = TimeDelta::hours(1);
    let lost_until = |history: &mut EventHistoryDescription| history.retained_from = Some(at("10:58:00"));
    let (_, progress) = poll_beside(-behind, Checkpoint::default(), "12:00:00", lost_until).await;
    let [gap] = progress.durable_gaps.as_slice() else { panic!("one gap") };
    let lost = TelemetryRange::TimeWindow { from: at("10:56:50"), until: at("10:58:00") };
    assert_eq!(gap.range, lost.canonical().unwrap());
}
