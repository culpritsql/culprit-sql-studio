//! What becomes of the incidents of a database when a whole fleet reads another one.
use super::{
    runtime::Runtime,
    source_reads::{self, archive::Archive, archive::open_incidents},
    support::{Frame, Harness},
};
use crate::{
    capture_fixtures::investigations::investigation_fixture,
    collector::{
        fleet::{FleetJournal, FleetRunner, test_support},
        outbox::Outbox,
    },
};
use culprit_core::telemetry::*;
use culprit_model::{
    DatabaseIdentity, EngineId,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
};
use culprit_protocol::{
    DiagnosticAnalysisStatus, DiagnosticLifecycle, FleetCollectionEvent, SourcePartition,
    collector_fleet::DiagnosticAnalysisIssue, diagnostic_revision::ReadLacks,
};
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
    fleet_reads_on(harness, (database, vec![("fixture", 5, SourcePartition::Target)]), minutes, archive).await
}

/// Each connection is read every so many minutes and leads to this server.
async fn fleet_reads_on(
    harness: &mut Harness,
    (database, connections): (DatabaseIdentity, Vec<(&'static str, u32, SourcePartition)>),
    minutes: u64,
    archive: Option<&Archive>,
) -> usize {
    let mut inventory = test_support::inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let target = inventory.targets.remove(0);
    for (name, every, _) in &connections {
        let mut target = target.clone();
        (target.id, target.connection, target.admission_group) = ((*name).into(), (*name).into(), (*name).into());
        target.schedules[0].every_seconds = every * 60;
        inventory.targets.push(target);
    }
    let journal = FleetJournal::open(&harness._directory.path().join("other-fleet"), &inventory, "one").await.unwrap();
    let backend = test_support::Backend::new();
    *backend.database.lock().unwrap() = database;
    *backend.servers.lock().unwrap() = connections.into_iter().map(|(name, _, server)| (name, server)).collect();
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

/// The poll that opened its incident named the server that answered.
async fn incident_of_a_server() -> Runtime {
    let fixture = investigation_fixture();
    let mut source = fixture.baseline_source;
    source.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: EngineId::from_static("mssql"),
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture-replica-set"),
            native: NativeIdentity::new("fixture-server"),
        }),
        epoch: source.observation.activity().unwrap().epoch.clone(),
    };
    let poll = Frame { source, records: vec![fixture.baseline_record.record] };
    Runtime::from_fixture(Harness::with_activity(poll).await).await
}

fn another_copy(server: &SourcePartition) -> SourcePartition {
    let SourcePartition::InstanceLocal { member: Some(member), epoch } = server.clone() else { panic!("{server:?}") };
    let member = SharedResourceIdentity { native: NativeIdentity::new("another copy"), ..member };
    SourcePartition::InstanceLocal { member: Some(member), epoch }
}

/// Without those that are over. One whose server nobody reads any more keeps its place for some hours, so that the next
/// one can name it.
async fn ongoing_incidents(outbox: &Outbox) -> Vec<DiagnosticEpisode> {
    let kept = open_incidents(outbox).await.into_iter();
    kept.filter(|incident| !incident.lifecycle.has_ended()).collect()
}

/// None of these connections has a poll, so nobody can ask what the incident asks. It says that once, however many
/// processes come after each other, and nothing else is new.
fn says_only_that_nobody_can_ask(open: &DiagnosticEpisode, before: &DiagnosticEpisode) {
    assert_eq!(open.issue, Some(DiagnosticAnalysisIssue::NoRoute));
    assert_eq!((open.is_news(), open.told_before()), (true, Some(before.revision)));
    assert_eq!((open.lifecycle, &open.unseen_end), (before.lifecycle, &before.unseen_end));
    assert_eq!((&open.latest, &open.last_seen_at), (&before.latest, &before.last_seen_at));
}

/// Another copy is read every minute, which says nothing about this one.
#[tokio::test(start_paused = true)]
async fn the_incident_of_a_server_that_is_read_every_two_hours_waits_for_two_planned_reads() {
    let mut runtime = incident_of_a_server().await;
    let [before] = ongoing_incidents(&runtime.fixture.outbox).await.try_into().expect("one incident");
    let (database, server) = (before.scope.target.database().unwrap().clone(), before.scope.partition.clone());
    let other = another_copy(&server);
    let both = vec![("seldom", 120, server), ("often", 1, other.clone())];
    fleet_reads_on(&mut runtime.fixture, (database.clone(), both), 90, None).await;
    let [open] = ongoing_incidents(&runtime.fixture.outbox).await.try_into().expect("its next read isn't due yet");
    says_only_that_nobody_can_ask(&open, &before);

    // Now this connection leads to the other copy too.
    std::fs::remove_dir_all(runtime.fixture._directory.path().join("other-fleet")).unwrap();
    let both = vec![("seldom", 120, other.clone()), ("often", 1, other)];
    fleet_reads_on(&mut runtime.fixture, (database.clone(), both.clone()), 110, None).await;
    assert_eq!(ongoing_incidents(&runtime.fixture.outbox).await.len(), 1, "one planned read has missed it");
    std::fs::remove_dir_all(runtime.fixture._directory.path().join("other-fleet")).unwrap();
    fleet_reads_on(&mut runtime.fixture, (database, both), 260, None).await;
    assert!(ongoing_incidents(&runtime.fixture.outbox).await.is_empty(), "both have");
}

/// A failover leads its connection to another copy, and nothing proves that this one took over.
#[tokio::test(start_paused = true)]
async fn the_incident_of_a_server_ends_an_hour_after_another_one_answers_for_its_database() {
    let mut runtime = incident_of_a_server().await;
    let [before] = ongoing_incidents(&runtime.fixture.outbox).await.try_into().expect("one incident");
    let (database, server) = (before.scope.target.database().unwrap().clone(), before.scope.partition.clone());
    let other = another_copy(&server);
    let leads_to = |server: &SourcePartition| (database.clone(), vec![("fixture", 5, server.clone())]);
    fleet_reads_on(&mut runtime.fixture, leads_to(&server), 90, None).await;
    for _ in 0..2 {
        fleet_reads_on(&mut runtime.fixture, leads_to(&other), 45, None).await;
        let [open] = ongoing_incidents(&runtime.fixture.outbox)
            .await
            .try_into()
            .expect("each process waits for an hour of its own");
        says_only_that_nobody_can_ask(&open, &before);
    }
    fleet_reads_on(&mut runtime.fixture, leads_to(&other), 75, None).await;
    assert!(ongoing_incidents(&runtime.fixture.outbox).await.is_empty());

    let written = runtime.transitions(&before.latest.capture).await.into_iter().flatten();
    let ended = written.max_by_key(|revision| revision.episode.revision).unwrap().episode;
    assert_eq!((&ended.id, ended.lifecycle), (&before.id, DiagnosticLifecycle::NoLongerObserved));
    assert_eq!((&ended.latest, &ended.recovery), (&before.latest, &None));
    let unseen = ended.unseen_end.clone().expect("it says why");
    assert_eq!(unseen.why, ReadLacks::OtherServer);
    assert!(unseen.until.unwrap().datetime() - unseen.since.datetime() >= chrono::TimeDelta::hours(1));

    // Its server answers again, and the trouble is still there.
    runtime.baseline_again().await;
    let [again] = ongoing_incidents(&runtime.fixture.outbox).await.try_into().expect("it is read again");
    assert_ne!(again.id, before.id, "nobody saw what happened in between");
    assert_eq!(again.earlier.as_ref().map(|earlier| &earlier.id), Some(&before.id));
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
    let refuses = |change: &DiagnosticRevision| change.episode.lifecycle == DiagnosticLifecycle::NoLongerObserved;
    runtime.fixture.plant(refuses).await;
    let reads = fleet_reads(&mut runtime.fixture, another_database(), 120, None).await;
    assert!(reads >= 24, "{reads} reads in two hours");
    assert_eq!(open_incidents(&runtime.fixture.outbox).await.len(), 1);

    runtime.fixture.plant(|_| false).await;
    fleet_reads(&mut runtime.fixture, another_database(), 75, None).await;
    assert!(open_incidents(&runtime.fixture.outbox).await.is_empty());
}
