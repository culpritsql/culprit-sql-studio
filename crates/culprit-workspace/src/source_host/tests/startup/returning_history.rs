//! A start waits for the archive only until it knows what is there. While the archive gives that back, every database is
//! read, and only the diagnoses that need it wait.

use super::shard::{Reads, Samples, Shard, free_address, get, schedule};
use super::*;
use culprit_collector::clock;
use culprit_native_collector::collector::delivery::{
    diagnostic_recovery::load_diagnostic_checkpoint, recovery::RecoveryStore as _,
};
use std::sync::atomic::AtomicBool;
use tokio::time::Instant;

/// Only the archive has its last diagnosis.
const MISSING: &str = "missing";
/// The queue has everything of it.
const COMPLETE: &str = "complete";
const DATABASES: [(&str, &str); 2] = [(MISSING, "west"), (COMPLETE, "north")];
/// Three or four samples of each database.
const A_WHILE: Duration = Duration::from_secs(200);

impl Shard<Samples> {
    /// As on a volume from before that diagnosis. Its samples are all there.
    fn loses_the_diagnosis(&self, controller_key: &str) {
        let journal = rusqlite::Connection::open(self.config.state.join("outbox/journal.sqlite3")).unwrap();
        let lost = journal.execute("DELETE FROM diagnostic_heads WHERE controller_key=?1", [controller_key]).unwrap();
        assert_eq!(lost, 1);
    }

    /// The samples here that wait for their diagnosis.
    fn waiting(&self, database: &str) -> usize {
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
        let path = self.config.state.join("outbox/journal.sqlite3");
        let journal = rusqlite::Connection::open_with_flags(path, flags).unwrap();
        let waiting = "SELECT count(*) FROM diagnostic_inputs WHERE acknowledged=0 AND instr(source_json,?1)>0";
        journal.query_row(waiting, [format!("\"{database}\"")], |row| row.get::<_, u32>(0)).unwrap() as usize
    }

    fn taken_since(&self, database: &str, start: Instant) -> usize {
        self.log.taken.lock().unwrap()[database].iter().filter(|(at, _)| *at >= start).count()
    }

    async fn ready(&self) -> String {
        let reply = get(self.config.health_listen, "/ready").await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        reply
    }
}

/// The archive answers until the first diagnosis has to come back. An incident begins before it answers again.
#[tokio::test(start_paused = true)]
async fn every_database_is_read_while_the_last_diagnosis_of_one_is_only_in_a_silent_archive() {
    let used = Arc::new(AtomicBool::new(false));
    let answer = {
        let (busy, idle, used) = (Reads::recorded(), Reads::recorded().idle(), used.clone());
        move |database: &str, request: &CollectionRequest| {
            let reads = if used.load(Ordering::SeqCst) { &busy } else { &idle };
            reads.answer(database, request)
        }
    };
    let activity = schedule("activity", 60, ScheduledCollection::Activity { policy: ActivityPolicy::default() });
    let mut shard = Shard::<Samples>::new(&DATABASES, &[activity], OutboxLimits::default(), answer).await;
    shard.config.health_listen = free_address();
    shard.during(tokio::time::sleep(A_WHILE)).await;

    let heads = shard.local.recovery.diagnostic_heads(None, 10).await.unwrap().heads;
    let head = heads.iter().find(|head| head.target.name() == MISSING).unwrap();
    shard.loses_the_diagnosis(&head.controller_key);
    shard.archive.falls_silent_at(&format!("manifests/{}.json", head.manifest_digest));
    let (until, answered) = shard
        .during(async {
            let start = Instant::now();
            tokio::time::sleep(A_WHILE).await;
            used.store(true, Ordering::SeqCst);
            tokio::time::sleep(A_WHILE).await;
            for (database, _) in DATABASES {
                shard.log.assert_on_time(database, start..Instant::now());
            }
            assert!(shard.waiting(MISSING) >= shard.taken_since(MISSING, start), "none may begin a new history");
            assert!(shard.waiting(COMPLETE) <= 1, "it needs nothing from the archive");
            assert!(shard.ready().await.contains("diagnosis-returning: "));

            let answered = clock::now();
            shard.archive.answers(true);
            tokio::time::sleep(A_WHILE).await;
            assert!(shard.waiting(MISSING) <= 1);
            assert!(!shard.ready().await.contains("diagnosis-returning"));
            let until = Instant::now();
            tokio::time::sleep(Duration::from_secs(60)).await;
            (until, answered)
        })
        .await;

    assert!(shard.log.refused.lock().unwrap().is_empty());
    for (database, _) in DATABASES {
        // Every sample has one diagnosis, from before the restart to the end.
        let diagnoses = shard.diagnoses(database, until).await;
        assert!(diagnoses.iter().all(|diagnosis| diagnosis.refusals.is_empty()), "{database}: {diagnoses:#?}");
    }
    let heads = shard.local.recovery.diagnostic_heads(None, 10).await.unwrap().heads;
    let head = heads.iter().find(|head| head.target.name() == MISSING).unwrap();
    let last = load_diagnostic_checkpoint(&*shard.local.recovery, head).await.unwrap();
    let began = last.checkpoint().episodes.iter().map(|incident| incident.first_seen_at.datetime()).min().unwrap();
    let began_before = (answered - began).to_std().unwrap();
    assert!(began_before > A_WHILE - Samples::LONGEST_GAP, "it began {began_before:?} before the archive answered");
}
