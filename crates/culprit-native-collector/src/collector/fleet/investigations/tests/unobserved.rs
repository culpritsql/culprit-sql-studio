//! What becomes of the incidents of a database when a whole fleet reads another one.
use super::{
    runtime::Runtime,
    source_reads::{self, archive::Archive, archive::open_incidents},
    support::Harness,
};
use crate::collector::{
    diagnostics::Planted,
    fleet::{FleetJournal, FleetRunner, test_support},
};
use culprit_core::telemetry::*;
use culprit_model::DatabaseIdentity;
use culprit_protocol::{DiagnosticAnalysisStatus, DiagnosticLifecycle, FleetCollectionEvent};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

fn another_database() -> DatabaseIdentity {
    let database = test_support::Backend::new().database.into_inner().unwrap();
    DatabaseIdentity { incarnation: Some("restored".into()), ..database }
}

/// One process that reads this database every five minutes, and how often it did.
async fn fleet_reads(
    harness: &mut Harness,
    database: DatabaseIdentity,
    minutes: u64,
    archive: Option<&Archive>,
) -> usize {
    let mut inventory = test_support::inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    inventory.targets[0].schedules[0].every_seconds = 300;
    let journal = FleetJournal::open(&harness._directory.path().join("other-fleet"), &inventory, "one").await.unwrap();
    let backend = test_support::Backend::new();
    *backend.database.lock().unwrap() = database;
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut harness.outbox).unwrap();
    if let Some(archive) = archive {
        runner = runner.with_recovery(&archive.store).unwrap();
    }
    let (stop, began) = (CancellationToken::new(), tokio::time::Instant::now());
    let report = |_: &FleetCollectionEvent| {
        if began.elapsed() >= Duration::from_secs(minutes * 60) {
            stop.cancel();
        }
        Ok(())
    };
    runner.run(&stop, None, report).await.unwrap();
    backend.reads.lock().unwrap().len()
}

/// Its database was restored under another ID, or somebody took it out of the configuration.
#[tokio::test(start_paused = true)]
async fn the_incident_of_a_database_that_nobody_reads_ends_after_an_hour_of_one_process() {
    let mut runtime = Runtime::new().await;
    let [before] = open_incidents(&runtime.fixture.outbox).await.try_into().expect("one incident");
    let own = before.scope.target.database().unwrap().clone();
    fleet_reads(&mut runtime.fixture, own, 90, None).await;
    let [read] = open_incidents(&runtime.fixture.outbox).await.try_into().expect("somebody reads its database");
    assert!(!read.lifecycle.has_ended());

    std::fs::remove_dir_all(runtime.fixture._directory.path().join("other-fleet")).unwrap();
    for _ in 0..2 {
        fleet_reads(&mut runtime.fixture, another_database(), 45, None).await;
        assert_eq!(open_incidents(&runtime.fixture.outbox).await.len(), 1, "each process waits for an hour of its own");
    }
    fleet_reads(&mut runtime.fixture, another_database(), 75, None).await;
    assert!(open_incidents(&runtime.fixture.outbox).await.is_empty());

    let written = runtime.transitions(&before.latest.capture).await.into_iter().flatten();
    let ended = written.max_by_key(|revision| revision.episode.revision).unwrap().episode;
    assert_eq!((&ended.id, ended.lifecycle), (&before.id, DiagnosticLifecycle::NoLongerObserved));
    assert_eq!((&ended.latest, &ended.recovery), (&before.latest, &None));
    assert_eq!(ended.analysis, DiagnosticAnalysisStatus::Unresolved, "nobody will ask its question");

    runtime.baseline_again().await;
    let [again] = open_incidents(&runtime.fixture.outbox).await.try_into().expect("it is read again");
    assert_ne!(again.id, before.id, "nobody saw what happened in between");
}

/// The last sample of such a database has nearly always left the queue by then.
#[tokio::test(start_paused = true)]
async fn its_last_sample_comes_back_from_the_archive_for_the_end() {
    let archive = Archive::new().await;
    let mut runtime = Runtime::from_fixture(source_reads::fixture_with_fence(Some(&archive.owner)).await).await;
    let before = open_incidents(&runtime.fixture.outbox).await;
    assert!(!before.is_empty());
    archive.take_over(&mut runtime).await;
    for incident in &before {
        assert!(source_reads::archive::has_left(&runtime, &incident.latest.capture.observation_id).await);
    }
    fleet_reads(&mut runtime.fixture, another_database(), 75, Some(&archive)).await;
    assert!(open_incidents(&runtime.fixture.outbox).await.is_empty());
    assert_eq!(source_reads::archive::still_read(&runtime.fixture.outbox).await, 0, "nothing is held any more");
}

/// An incident whose end can't be saved stays open and is tried again. No read waits for it.
#[tokio::test(start_paused = true)]
async fn an_end_that_the_history_refuses_costs_no_read() {
    let mut runtime = Runtime::new().await;
    let refuses = |change: &DiagnosticRevision| {
        (change.episode.lifecycle == DiagnosticLifecycle::NoLongerObserved).then_some(Planted::BrokenRule)
    };
    runtime.fixture.plant(refuses).await;
    let reads = fleet_reads(&mut runtime.fixture, another_database(), 120, None).await;
    assert!(reads >= 24, "{reads} reads in two hours");
    assert_eq!(open_incidents(&runtime.fixture.outbox).await.len(), 1);

    runtime.fixture.plant(|_| None).await;
    fleet_reads(&mut runtime.fixture, another_database(), 75, None).await;
    assert!(open_incidents(&runtime.fixture.outbox).await.is_empty());
}
