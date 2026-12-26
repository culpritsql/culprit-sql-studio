//! A failover can move a database to a server whose clock is behind. That must not cost any database its polls or its
//! diagnoses.

use super::shard::{Reads, Samples, Shard, schedule};
use super::*;
use culprit_collector::clock;
use culprit_protocol::DiagnosisRefusal;
use std::sync::atomic::AtomicI64;
use tokio::time::Instant;

const MOVED: &str = "moved";
const DATABASES: [(&str, &str); 2] = [(MOVED, "west"), ("other", "north")];

#[tokio::test(start_paused = true)]
async fn a_server_clock_that_goes_back_costs_one_diagnosis_and_no_other_database_notices() {
    let (reads, behind) = (Reads::recorded(), Arc::new(AtomicI64::new(0)));
    let activity = schedule("activity", 60, ScheduledCollection::Activity { policy: ActivityPolicy::default() });
    let shard = {
        let behind = behind.clone();
        let answer = move |database: &str, request: &CollectionRequest| {
            let minutes = if database == MOVED { behind.load(Ordering::SeqCst) } else { 0 };
            reads.answer_at(clock::now() - chrono::TimeDelta::minutes(minutes), database, request)
        };
        Shard::<Samples>::new(&DATABASES, &[activity], OutboxLimits::default(), answer).await
    };
    let (started, moved, stopped) = shard
        .during(async {
            let started = Instant::now();
            tokio::time::sleep(Duration::from_secs(200)).await;
            behind.store(6, Ordering::SeqCst);
            let moved = Instant::now();
            // Long enough for the clock to catch up with the last sample from before.
            tokio::time::sleep(Duration::from_secs(600)).await;
            (started, moved, Instant::now())
        })
        .await;

    for (database, _) in DATABASES {
        shard.log.assert_on_time(database, started..stopped);
        let diagnoses = shard.diagnoses(database, stopped - Duration::from_secs(60)).await;
        let last_before = diagnoses.iter().rfind(|diagnosis| diagnosis.sampled < moved).unwrap();
        assert!(last_before.records > 0, "an incident has to be open when the clock goes back");
        let refused = diagnoses.iter().filter(|diagnosis| !diagnosis.refusals.is_empty()).collect::<Vec<_>>();
        if database != MOVED {
            assert!(refused.is_empty(), "{refused:?}");
            continue;
        }
        let [refused] = refused[..] else { panic!("only the first sample is refused: {refused:?}") };
        assert_eq!(refused.refusals, [DiagnosisRefusal::ClockWentBack].into());
        assert!((moved..moved + Samples::LONGEST_GAP).contains(&refused.sampled));
        assert!(diagnoses.last().unwrap().records > 0, "the incident goes on once the clock has caught up");
    }
    assert_eq!(*shard.log.refused.lock().unwrap(), [(MOVED.to_owned(), DiagnosisRefusal::ClockWentBack, 1)]);
}
