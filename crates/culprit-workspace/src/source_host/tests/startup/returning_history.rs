//! A start waits for the archive only until it knows what is there. While the archive gives that back, every database is
//! read, and only the diagnoses that need it wait.

use super::shard::{self, Reads, Samples, Shard, free_address, get, schedule};
use super::*;
use culprit_collector::{clock, delivery::operation::MAX_BACKOFF_MS};
use culprit_core::evidence::settled_diagnostic_parent;
use culprit_native_collector::collector::delivery::recovery::RecoveryStore as _;
use culprit_protocol::DiagnosticLifecycle;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::AtomicBool,
};
use tokio::time::Instant;

/// Only the archive has its last diagnosis.
const MISSING: &str = "missing";
/// The queue has everything of it.
const COMPLETE: &str = "complete";
const DATABASES: [(&str, &str); 2] = [(MISSING, "west"), (COMPLETE, "north")];
const POLL_SECONDS: u32 = 60;
const RECOVERY_CHECK: Duration = Duration::from_secs(5);
/// Three or four samples of each database.
const A_WHILE: Duration = Duration::from_secs(200);
/// The first upload can have begun its longest rest just before the archive came back. Two polls later everything that
/// waited behind it is there too.
const ALL_ARCHIVED: Duration = Duration::from_secs(MAX_BACKOFF_MS as u64 / 1_000 + 2 * POLL_SECONDS as u64);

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

    /// A locally acknowledged sample can still have its diagnosis in the upload queue.
    async fn archive_has_diagnoses_before(&self, cutoff: Instant) -> bool {
        let archived = self.archived().await;
        let diagnosed = archived
            .iter()
            .filter_map(|range| settled_diagnostic_parent(&range.source))
            .map(|parent| parent.capture.observation_id.as_str())
            .collect::<BTreeSet<_>>();
        let taken = self.log.taken.lock().unwrap();
        taken.values().flatten().all(|(at, id)| *at >= cutoff || diagnosed.contains(id.as_str()))
    }

    /// The history is back within a while, and the archive has every diagnosis after the longest rest of an upload.
    async fn recover_diagnoses(&self) -> Instant {
        let resumed = Instant::now();
        self.archive.answers(true);
        let caught_up = async || {
            DATABASES.iter().all(|(database, _)| self.taken_since(database, resumed) > 0)
                && self.waiting(MISSING) <= 1
                && !self.ready().await.contains("diagnosis-returning")
        };
        shard::until(
            &self.config,
            "both databases sampled and the missing history restored",
            (A_WHILE, RECOVERY_CHECK),
            caught_up,
        )
        .await;

        // Freeze the set of samples. New polls continue while the archive catches up.
        let cutoff = Instant::now();
        let remaining = ALL_ARCHIVED.saturating_sub(resumed.elapsed());
        let archived = async || self.archive_has_diagnoses_before(cutoff).await;
        shard::until(&self.config, "a committed diagnosis for each sample", (remaining, RECOVERY_CHECK), archived)
            .await;
        cutoff
    }

    /// Everything that was told of each incident of a database, the first answer first.
    async fn incidents(&self, database: &str) -> BTreeMap<String, Vec<Box<DiagnosticRevision>>> {
        let mut incidents = BTreeMap::<_, Vec<_>>::new();
        for range in self.archived().await {
            let is_diagnosis = matches!(range.source.observation, SourceObservation::Diagnostics(_));
            if !is_diagnosis || range.source.target.name() != database {
                continue;
            }
            for told in shard::revisions(&self.local, &range).await {
                incidents.entry(told.episode.id.clone()).or_default().push(told);
            }
        }
        incidents.values_mut().for_each(|told| told.sort_by_key(|answer| answer.episode.revision));
        incidents
    }

    async fn ready(&self) -> String {
        let reply = get(self.config.health_listen, "/ready").await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        reply
    }
}

#[tokio::test(start_paused = true)]
async fn every_database_is_read_while_the_last_diagnosis_of_one_is_only_in_a_silent_archive() {
    an_incident_begins_while_the_archive_is_silent(true).await;
}

#[tokio::test(start_paused = true)]
async fn an_incident_that_ends_before_the_last_diagnosis_is_back_is_told_as_well() {
    an_incident_begins_while_the_archive_is_silent(false).await;
}

/// The archive answers until the first diagnosis has to come back.
async fn an_incident_begins_while_the_archive_is_silent(goes_on: bool) {
    let used = Arc::new(AtomicBool::new(false));
    let answer = {
        let (busy, idle, used) = (Reads::recorded().with_long_requests(), Reads::recorded().idle(), used.clone());
        move |database: &str, request: &CollectionRequest| {
            let reads = if used.load(Ordering::SeqCst) { &busy } else { &idle };
            reads.answer(database, request)
        }
    };
    let activity =
        schedule("activity", POLL_SECONDS, ScheduledCollection::Activity { policy: ActivityPolicy::default() });
    let mut shard = Shard::<Samples>::new(&DATABASES, &[activity], OutboxLimits::default(), answer).await;
    shard.config.health_listen = free_address();
    shard.during(tokio::time::sleep(A_WHILE)).await;

    let heads = shard.local.recovery.diagnostic_heads(None, 10).await.unwrap().heads;
    let head = heads.iter().find(|head| head.target.name() == MISSING).unwrap();
    shard.loses_the_diagnosis(&head.controller_key);
    shard.archive.falls_silent_at(&format!("manifests/{}.json", head.manifest_digest));
    let (until, answered, over) = shard
        .during(async {
            let start = Instant::now();
            tokio::time::sleep(A_WHILE).await;
            used.store(true, Ordering::SeqCst);
            tokio::time::sleep(A_WHILE).await;
            let over = clock::now();
            if !goes_on {
                used.store(false, Ordering::SeqCst);
                tokio::time::sleep(A_WHILE).await;
            }
            for (database, _) in DATABASES {
                shard.log.assert_on_time(database, start..Instant::now());
            }
            assert!(shard.waiting(MISSING) >= shard.taken_since(MISSING, start), "none may begin a new history");
            assert!(shard.waiting(COMPLETE) <= 1, "it needs nothing from the archive");
            assert!(shard.ready().await.contains("diagnosis-returning: "));

            let answered = clock::now();
            let until = shard.recover_diagnoses().await;
            (until, answered, over)
        })
        .await;

    assert!(shard.log.refused.lock().unwrap().is_empty());
    for (database, _) in DATABASES {
        // Every sample has one diagnosis, from before the restart to the end.
        let diagnoses = shard.diagnoses(database, until).await;
        assert!(diagnoses.iter().all(|diagnosis| diagnosis.refusals.is_empty()), "{database}: {diagnoses:#?}");
    }
    let incidents = shard.incidents(MISSING).await;
    assert!(!incidents.is_empty());
    let mut any_goes_on = false;
    for told in incidents.values() {
        let (first, last) = (&told[0], told.last().unwrap());
        // An alert asks for what was found in the last minutes, and the incident itself says since when it goes on.
        assert!(first.analyzed_at.datetime() >= answered, "nobody could find it before");
        let began_before = (answered - first.episode.first_seen_at.datetime()).to_std().unwrap();
        // The second sample that has the request opens its incident.
        let least = A_WHILE - 2 * Samples::LONGEST_GAP;
        assert!(began_before > least, "it began {began_before:?} before the archive answered");
        let has_ended = last.episode.lifecycle == DiagnosticLifecycle::Resolved;
        assert!(goes_on || has_ended && last.episode.last_seen_at.datetime() <= over, "{last:#?}");
        any_goes_on |= !has_ended;
    }
    assert_eq!(any_goes_on, goes_on);
}
