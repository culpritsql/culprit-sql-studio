//! What a server is about to drop is read first, also after a start.
use super::*;
use chrono::{DateTime, TimeDelta, Utc};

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
