//! A source of events names where its next read goes on, and which part of the window it couldn't cover.
use super::*;
use crate::collector::fleet::test_support::*;
use crate::collector::fleet::work::progress::Progress;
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
    let clock = parse_time(&at(clock)).unwrap();
    let collection = ScheduledCollection::DeadlockHistory { window_seconds: 3_600, overlap_seconds: LATE_BY_SECONDS };
    let job = job(&inventory(collection));
    let (request, pending_gap) = windows::request(&job.schedule, &job.subject, &checkpoint, clock).unwrap();
    let CollectionSelection::DeadlockHistory { from, until, .. } = &request.selection else { unreachable!() };
    let mut history = EventHistoryDescription {
        from: from.clone(),
        until: until.clone(),
        observed_at: clock.to_rfc3339(),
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
    let progress = checkpoint.after_capture(&job, &captured.unwrap().manifest, clock).unwrap();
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
