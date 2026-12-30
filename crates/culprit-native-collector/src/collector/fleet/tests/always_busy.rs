use super::*;
use culprit_model::{LimitedResource, MeasurementScope, error::PressureReading, error_detail::CollectionStop};
use culprit_protocol::CollectionStatus;

/// The whole way from the schedule to the source: what the scheduler decides has to arrive there.
#[tokio::test(start_paused = true)]
async fn a_server_that_never_has_room_still_answers_a_read_that_is_three_periods_late() {
    const PERIOD: u64 = 300;
    let root = tempfile::tempdir().unwrap();
    let mut inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Operational });
    inventory.targets[0].schedules[0].every_seconds = PERIOD as u32;
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    *backend.too_high.lock().unwrap() = Some(PressureReading {
        scope: MeasurementScope::Server,
        resource: Some(LimitedResource::Cpu),
        metric: Some("cpu".into()),
        value: Some(95.0),
        limit: Some(70.0),
        sample_age_seconds: Some(0),
    });
    let started = tokio::time::Instant::now();
    let mut answers = vec![];
    let report = |event: &culprit_protocol::FleetCollectionEvent| {
        answers.push((event.status.clone(), started.elapsed().as_secs()));
        Ok(())
    };
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    runner.run_reporting(&CancellationToken::new(), Some(14), |_| Ok(()), |_| Ok(()), report).await.unwrap();
    let refused = CollectionStatus::Incomplete(CollectionStop::Pressure);
    assert!(answers.iter().all(|(status, _)| [&refused, &CollectionStatus::Complete].contains(&status)), "{answers:?}");
    let complete = answers.iter().filter(|(status, _)| *status == CollectionStatus::Complete);
    let complete = complete.map(|(_, at)| *at).collect::<Vec<_>>();
    assert!(complete.len() >= 2 && answers[0].0 == refused, "{answers:?}");
    // Three periods late the first time, and a period and three more after that.
    assert!((3 * PERIOD..4 * PERIOD).contains(&complete[0]), "{answers:?}");
    assert!((4 * PERIOD..5 * PERIOD).contains(&(complete[1] - complete[0])), "{answers:?}");
}
