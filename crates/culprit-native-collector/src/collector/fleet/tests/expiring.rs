//! What a server is about to drop is read first, also after a start.
use super::*;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_collector::failing::Stage;

/// Three databases that were read up to 10, 45 and 50 minutes ago. The first two share a pool.
async fn reads(root: &std::path::Path, keeps_seconds: Option<u32>) -> (Vec<String>, Vec<Option<TimeDelta>>) {
    let mut inventory = servers(ScheduledCollection::ResourceHistory { window_seconds: 3_600, overlap_seconds: 0 });
    for target in &mut inventory.targets {
        target.schedules[0].every_seconds = 900;
    }
    let journal = FleetJournal::open(&root.join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.join("outbox")).await;
    let backend = Backend::new();
    *backend.keeps_seconds.lock().unwrap() = keeps_seconds;
    let wall = culprit_collector::clock::now;
    let jobs = Scheduler::new(&inventory, "one").unwrap();
    let jobs = jobs.periodic_jobs().cloned().collect::<Vec<_>>();
    for (job, minutes) in jobs.iter().zip([10, 45, 50]) {
        let read = Some((wall() - TimeDelta::minutes(minutes)).to_rfc3339());
        journal.save(&job.key, &Checkpoint { last_until: read, ..Default::default() }).await.unwrap();
    }
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    runner.run(&CancellationToken::new(), Some(3), |_| Ok(())).await.unwrap();
    // How long after the end of what was read the scheduler expects the loss.
    let mut kept = vec![];
    for job in &jobs {
        let until = journal.load(&job.key).await.unwrap().last_until.unwrap();
        let until: DateTime<Utc> = until.parse().unwrap();
        let loses_at = runner.scheduler.loses_at(&job.key);
        let from_now = loses_at.map(|at| TimeDelta::from_std(at.saturating_sub(runner.started.elapsed())).unwrap());
        kept.push(from_now.map(|left| wall() + left - until));
    }
    let reads = backend.reads.lock().unwrap().clone();
    (reads, kept)
}

#[tokio::test(start_paused = true)]
async fn after_a_start_the_samples_that_a_server_drops_first_are_read_first() {
    let root = tempfile::tempdir().unwrap();
    let (reads_first, kept) = reads(root.path(), Some(3_600)).await;
    assert_eq!(reads_first, ["other", "second", "first"]);
    assert_eq!(kept, [Some(TimeDelta::hours(1)); 3], "each read moves the time of the next loss");

    let root = tempfile::tempdir().unwrap();
    let (reads_first, kept) = reads(root.path(), None).await;
    assert_eq!(reads_first[0], "first", "nobody knows how long the servers keep them");
    assert_eq!(kept, [None; 3]);
}

/// The hour before the first of them is over, and nothing can bring it back.
#[tokio::test(start_paused = true)]
async fn samples_that_are_gone_already_hurry_nobody() {
    let root = tempfile::tempdir().unwrap();
    let (reads_first, _) = reads(root.path(), Some(2_400)).await;
    assert_eq!(reads_first[0], "first");
}

/// Nobody can tell any more up to when one database was read. The start goes on, and the others keep their places.
#[tokio::test(start_paused = true)]
async fn a_damaged_record_of_one_database_costs_the_others_neither_the_start_nor_their_places() {
    let root = tempfile::tempdir().unwrap();
    let inventory = servers(ScheduledCollection::ResourceHistory { window_seconds: 3_600, overlap_seconds: 0 });
    let state = root.path().join("state");
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    *backend.keeps_seconds.lock().unwrap() = Some(3_600);
    let jobs = Scheduler::new(&inventory, "one").unwrap();
    let jobs = jobs.periodic_jobs().cloned().collect::<Vec<_>>();
    let read = Some((culprit_collector::clock::now() - TimeDelta::minutes(50)).to_rfc3339());
    for job in &jobs {
        journal.save(&job.key, &Checkpoint { last_until: read.clone(), ..Default::default() }).await.unwrap();
    }
    let damage = "UPDATE jobs SET state_json='[' WHERE id=?1";
    rusqlite::Connection::open(state.join("schedule.sqlite3")).unwrap().execute(damage, [&jobs[0].key]).unwrap();
    let records = outbox.records().clone();
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();

    let noted = runner.restore_retention().await;
    assert!(noted.is_err(), "the damage isn't hidden");
    let known = jobs.iter().map(|job| runner.scheduler.loses_at(&job.key).is_some()).collect::<Vec<_>>();
    assert_eq!(known, [false, true, true]);

    failing::serve(&mut runner, 5, |_| Ok(())).await.unwrap();
    let reads = backend.reads.lock().unwrap().clone();
    assert!(reads.contains(&"second".to_owned()) && reads.contains(&"other".to_owned()), "{reads:?}");
    let now = culprit_collector::clock::now().timestamp_millis();
    assert_eq!(records.failing().broken(Stage::Schedule, now), None, "one damaged record is no broken schedule");
}
