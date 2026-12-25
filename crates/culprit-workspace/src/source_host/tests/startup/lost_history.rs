//! The archive can lose an object for good, or its whole container for a while. The database whose history it was goes on
//! as well as it can, and no other database notices.

use super::shard::{Reads, Samples, Shard, schedule};
use super::*;
use culprit_core::evidence::RangeManifest;
use culprit_native_collector::collector::delivery::recovery::RecoveryStore as _;
use culprit_protocol::DiagnosisRefusal;
use tokio::time::Instant;

const LOST: &str = "lost";
const DATABASES: [(&str, &str); 2] = [(LOST, "west"), ("other", "north")];
/// Three or four samples of each database.
const A_WHILE: Duration = Duration::from_secs(200);

/// Every database has an incident.
async fn shard() -> Shard<Samples> {
    let reads = Reads::recorded();
    let activity = schedule("activity", 60, ScheduledCollection::Activity { policy: ActivityPolicy::default() });
    let answer = move |database: &str, request: &CollectionRequest| reads.answer(database, request);
    Shard::new(&DATABASES, &[activity], OutboxLimits::default(), answer).await
}

impl Shard<Samples> {
    async fn first_sample(&self) -> RangeManifest {
        let first = self.log.taken.lock().unwrap()[LOST][0].1.clone();
        self.archived().await.into_iter().find(|range| range.capture.observation_id == first).unwrap()
    }

    /// Both databases are polled on time for a while.
    async fn goes_on(&self) {
        let start = Instant::now();
        tokio::time::sleep(A_WHILE).await;
        for (database, _) in DATABASES {
            self.log.assert_on_time(database, start..Instant::now());
        }
    }

    /// A new volume, so that the archive has the only copy.
    fn loses_its_queue(&self) {
        std::fs::remove_dir_all(&self.config.state).unwrap();
    }

    /// The archive has a diagnosis of every sample, and the last ones are as good as before.
    async fn assert_diagnosed(&self, until: Instant, reported: &[(String, DiagnosisRefusal, u64)]) {
        self.archive.find_everything_again();
        for (database, _) in DATABASES {
            let diagnoses = self.diagnoses(database, until).await;
            let refused = diagnoses.iter().filter(|diagnosis| !diagnosis.refusals.is_empty()).count();
            assert_eq!(refused, 0, "{database}: {diagnoses:#?}");
            assert!(diagnoses.last().unwrap().records > 0, "{database} has an open incident");
        }
        assert_eq!(*self.log.refused.lock().unwrap(), reported);
        assert!(self.log.quarantined.lock().unwrap().is_empty(), "the archive still has every sample");
    }
}

/// The incident goes on with what the later samples show.
#[tokio::test(start_paused = true)]
async fn the_lost_first_sample_of_an_open_incident_stops_no_database_before_or_after_a_restart() {
    for (rows, damaged) in [(false, false), (false, true), (true, false), (true, true)] {
        let shard = shard().await;
        shard.during(shard.goes_on()).await;
        let sample = shard.first_sample().await;
        let manifest = format!("manifests/{}.json", sample.digest().unwrap());
        shard.archive.lose(if rows { &sample.batches[0].object } else { &manifest }, damaged);

        shard.during(shard.goes_on()).await;
        shard.during(shard.goes_on()).await;
        shard.loses_its_queue();
        let until = shard
            .during(async {
                shard.goes_on().await;
                let until = Instant::now();
                tokio::time::sleep(Duration::from_secs(60)).await;
                until
            })
            .await;
        shard.assert_diagnosed(until, &[]).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_start_without_the_last_diagnosis_of_one_database_says_so_and_begins_a_new_history() {
    let shard = shard().await;
    shard.during(shard.goes_on()).await;
    let heads = shard.local.recovery.diagnostic_heads(None, 10).await.unwrap().heads;
    let head = heads.iter().find(|head| head.target.name() == LOST).unwrap();
    shard.archive.lose(&format!("manifests/{}.json", head.manifest_digest), false);
    shard.loses_its_queue();
    let until = shard
        .during(async {
            shard.goes_on().await;
            let until = Instant::now();
            tokio::time::sleep(Duration::from_secs(60)).await;
            until
        })
        .await;
    shard.assert_diagnosed(until, &[(LOST.to_owned(), DiagnosisRefusal::HistoryMissing, 1)]).await;
}

/// Nobody can tell a container that is gone from one that comes back, so everything waits for it.
#[tokio::test(start_paused = true)]
async fn a_missing_container_delays_the_diagnoses_and_ends_none_of_them() {
    let shard = shard().await;
    shard
        .during(async {
            shard.goes_on().await;
            shard.archive.has_container(false);
            shard.goes_on().await;
            shard.goes_on().await;
        })
        .await;
    shard.archive.has_container(true);
    // Both adapters report a missing container as an outage, and only a new one needs an operator to set it up.
    shard.archive.answers(false);
    let until = shard
        .during(async {
            tokio::time::sleep(A_WHILE).await;
            shard.archive.answers(true);
            tokio::time::sleep(Duration::from_secs(60)).await;
            shard.goes_on().await;
            let until = Instant::now();
            tokio::time::sleep(Duration::from_secs(60)).await;
            until
        })
        .await;
    shard.assert_diagnosed(until, &[]).await;
}

/// The identity service is away, and the archive isn't.
#[tokio::test(start_paused = true)]
async fn a_sign_in_to_the_archive_that_fails_for_ten_minutes_stops_no_read_and_loses_nothing() {
    let shard = shard().await;
    let until = shard
        .during(async {
            shard.goes_on().await;
            shard.archive.signs_in(false);
            for _ in 0..3 {
                shard.goes_on().await;
            }
            let outage = shard.log.outages.lock().unwrap().last().cloned().flatten().expect("it counts as silent");
            assert_eq!((outage.collecting, outage.sign_in.as_deref()), (true, Some("no token")));
            shard.archive.signs_in(true);
            let until = Instant::now();
            for _ in 0..3 {
                shard.goes_on().await;
            }
            until
        })
        .await;
    assert_eq!(shard.log.outages.lock().unwrap().last(), Some(&None), "it answers again");
    let left = Outbox::inspect(&shard.config.state.join("outbox"), 1, None).await.unwrap().captures;
    assert!(left < 10, "{left} captures are left in the queue");
    shard.assert_diagnosed(until, &[]).await;
}
