//! A failover can move a database to a server whose clock is behind. That must not cost any database its polls or its
//! diagnoses.

use super::shard::{Reads, Shard, schedule};
use super::*;
use culprit_collector::clock;
use culprit_protocol::{CollectionStatus, DiagnosisRefusal, source_observation::SourceObservation};
use std::{
    collections::BTreeMap,
    sync::{Mutex, atomic::AtomicI64},
};
use tokio::time::Instant;

const MOVED: &str = "moved";
const DATABASES: [(&str, &str); 2] = [(MOVED, "west"), ("other", "north")];
const LONGEST_GAP: Duration = Duration::from_secs(75);

#[derive(Default)]
struct Log {
    samples: Mutex<BTreeMap<String, Vec<(Instant, String)>>>,
    refused: Mutex<Vec<(String, DiagnosisRefusal, u64)>>,
}

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        assert_eq!(event.status, CollectionStatus::Complete, "{:?}", event.diagnostic);
        let sample = (Instant::now(), event.capture.as_ref().unwrap().observation_id.clone());
        self.samples.lock().unwrap().entry(event.connection.clone()).or_default().push(sample);
        Ok(())
    }
    fn source_paused(&self, error: &culprit_model::Error) -> Result<()> {
        panic!("collection needs an operator: {error:?}")
    }
    fn diagnosis_refused(&self, connection: &str, refusal: &DiagnosisRefusal, samples: u64) -> Result<()> {
        self.refused.lock().unwrap().push((connection.into(), refusal.clone(), samples));
        Ok(())
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        Ok(())
    }
}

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
        Shard::<Log>::new(&DATABASES, &[activity], OutboxLimits::default(), answer).await
    };
    let (started, moved) = shard
        .during(async {
            let started = Instant::now();
            tokio::time::sleep(Duration::from_secs(200)).await;
            behind.store(6, Ordering::SeqCst);
            let moved = Instant::now();
            // Long enough for the clock to catch up with the last sample from before.
            tokio::time::sleep(Duration::from_secs(600)).await;
            (started, moved)
        })
        .await;

    let mut diagnoses = BTreeMap::new();
    for range in shard.archived().await {
        if let SourceObservation::Diagnostics(description) = range.source.observation {
            let parent = description.parent.capture.observation_id.clone();
            assert!(diagnoses.insert(parent, description).is_none(), "one diagnosis for each sample");
        }
    }
    let samples = shard.log.samples.lock().unwrap();
    for (database, _) in DATABASES {
        let times = [started].into_iter().chain(samples[database].iter().map(|(at, _)| *at)).collect::<Vec<_>>();
        let longest = times.windows(2).map(|pair| pair[1] - pair[0]).max().unwrap();
        assert!(longest <= LONGEST_GAP && times.len() > 12, "{database}: {longest:?}, {} samples", times.len());

        let until = moved + Duration::from_secs(540);
        let finished = samples[database].iter().filter(|(at, _)| *at < until).map(|(at, id)| {
            let diagnosis = diagnoses.get(id).unwrap_or_else(|| panic!("{database} has no diagnosis after {at:?}"));
            (*at, diagnosis)
        });
        let finished = finished.collect::<Vec<_>>();
        let last_before = finished.iter().rfind(|(at, _)| *at < moved).unwrap().1;
        assert!(last_before.records > 0, "an incident has to be open when the clock goes back");
        let refused = finished.iter().filter(|(_, diagnosis)| diagnosis.refusal.is_some()).collect::<Vec<_>>();
        if database != MOVED {
            assert!(refused.is_empty(), "{refused:?}");
            continue;
        }
        let [(at, refused)] = refused[..] else { panic!("only the first sample is refused: {refused:?}") };
        assert_eq!(refused.refusal, Some(DiagnosisRefusal::ClockWentBack));
        assert!(*at >= moved && *at < moved + LONGEST_GAP);
        assert!(finished.last().unwrap().1.records > 0, "the incident goes on once the clock has caught up");
    }
    assert_eq!(*shard.log.refused.lock().unwrap(), [(MOVED.to_owned(), DiagnosisRefusal::ClockWentBack, 1)]);
}
