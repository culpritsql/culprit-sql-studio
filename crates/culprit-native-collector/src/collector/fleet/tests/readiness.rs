//! `/ready` while the only pool waits. That is a decision of the fleet, so it doesn't count as a stop.

use super::*;
use crate::collector::{
    delivery::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects},
    fleet::{FleetRunner, PlannedWait},
};
use culprit_collector::health::CollectorHealth;
use culprit_evidence::delivery::contract::Contract;
use culprit_protocol::{FleetCollectionEvent, OutboxLimits};

/// Two databases of one pool, both read every minute.
fn one_pool() -> FleetInventory {
    let mut inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let mut second = inventory.targets[0].clone();
    (second.id, second.connection) = ("second".into(), "second".into());
    inventory.targets.push(second);
    inventory
}
fn has_stopped(health: &CollectorHealth) -> bool {
    health.readiness().unwrap().1.iter().any(|reason| reason.starts_with("reads-stopped: "))
}
/// Looks every ten seconds for two hours. After that the fleet does nothing any more, which must show.
async fn never_stops_before_its_end(
    runner: &mut FleetRunner<'_>,
    health: &CollectorHealth,
    mut after_read: impl FnMut(),
) {
    let stop = CancellationToken::new();
    let planned = |wait: PlannedWait<'_>| match wait {
        PlannedWait::Retry(retry) => health.restored_retry(retry),
        PlannedWait::Turn(rest) => health.resting(rest),
    };
    let report = |event: &FleetCollectionEvent| {
        after_read();
        health.collection(event).map(drop)
    };
    let watch = async {
        for look in 1..=720 {
            tokio::time::sleep(Duration::from_secs(10)).await;
            assert!(!has_stopped(health), "after {} seconds: {:?}", look * 10, health.readiness());
        }
        stop.cancel();
    };
    let run = runner.run_reporting(&stop, None, planned, |_| panic!("no read is lost"), report);
    tokio::join!(run, watch).0.unwrap();
    tokio::time::advance(Duration::from_secs(1_800)).await;
    assert!(has_stopped(health), "the wait is over, and nothing was read");
}

#[tokio::test(start_paused = true)]
async fn a_pool_that_waits_for_its_server_has_not_stopped() {
    // The pool is at its limit, or its load can't be read. Any other answer after that keeps the wait of the pool.
    for last in [CollectionStop::Pressure, CollectionStop::PressureUnavailable, CollectionStop::SourceNotReady] {
        let root = tempfile::tempdir().unwrap();
        let inventory = one_pool();
        let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
        let mut outbox = outbox(&root.path().join("outbox")).await;
        let backend = Backend::new();
        *backend.failure.lock().unwrap() = Some(CollectionStop::Pressure);
        let mut refusals = 1;
        let refuse = || {
            refusals += 1;
            *backend.failure.lock().unwrap() = Some(if refusals > 6 { last } else { CollectionStop::Pressure });
        };
        let health = CollectorHealth::new(&inventory, "one").unwrap();
        let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
        never_stops_before_its_end(&mut runner, &health, refuse).await;
        let reads = backend.reads.lock().unwrap().len();
        assert!((8..20).contains(&reads), "the waits grow up to a quarter of an hour, and {reads} reads were tried");
    }
}

/// The archive frees room while a read is still being refused, so the refusal is stored after the room was freed. The
/// read starts at once, and `/ready` must not go on saying that it waits. Nothing leaves the queue here, which would hide it.
#[tokio::test(start_paused = true)]
async fn a_refusal_that_came_too_late_ends_with_the_next_read_that_has_room() {
    let root = tempfile::tempdir().unwrap();
    let inventory = one_pool();
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let contract = Contract::new("pipeline".into(), "one".into(), "file:test".into(), digest(b"schema")).unwrap();
    let archive =
        ObjectRecoveryStore::create(NativeRecovery::fixture(), FileObjects::at(&root.path().join("archive")), contract)
            .await
            .unwrap();
    let backend = Backend::new();
    assert!(outbox.refused_for_room(&OutboxProblem::CapturesFull.error()));
    let delivery = outbox.delivery();
    let mut runner =
        FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap().with_recovery(&archive).unwrap();
    let stop = CancellationToken::new();
    runner.run_reporting(&stop, Some(1), |_| Ok(()), |_| panic!("no read is lost"), |_| Ok(())).await.unwrap();
    assert_eq!(backend.reads.lock().unwrap().len(), 1);
    assert!(delivery.refusal().is_none(), "the read had room");
}

/// The archive is away, so nothing leaves the queue, and no read finds room.
#[tokio::test(start_paused = true)]
async fn a_queue_that_stays_full_is_a_wait_and_not_a_stop() {
    let root = tempfile::tempdir().unwrap();
    let inventory = one_pool();
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    // A read needs a slot, and one each for its record and its diagnosis. One more is for a damaged capture.
    let limits = OutboxLimits { max_captures: 4, ..OutboxLimits::default() };
    let admission = crate::collector::capture::test_capture_admission();
    let mut outbox = Outbox::create(admission, &root.path().join("outbox"), limits).unwrap();
    outbox.recover().await.unwrap();
    for _ in 0..2 {
        crate::collector::outbox::tests::complete(&mut outbox).await;
    }
    let contract = Contract::new("pipeline".into(), "one".into(), "file:test".into(), digest(b"schema")).unwrap();
    let archive =
        ObjectRecoveryStore::create(NativeRecovery::fixture(), FileObjects::at(&root.path().join("archive")), contract)
            .await
            .unwrap();
    let backend = Backend::new();
    let health = CollectorHealth::new(&inventory, "one").unwrap();
    let runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    never_stops_before_its_end(&mut runner.with_recovery(&archive).unwrap(), &health, || {}).await;
    assert!(backend.reads.lock().unwrap().is_empty(), "no read had room");
}
