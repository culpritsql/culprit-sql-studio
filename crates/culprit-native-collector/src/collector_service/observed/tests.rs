use super::*;
use crate::collector::{
    delivery::{journal::DeliveryJournal, object_store::files::FileObjects},
    outbox::Outbox,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::error_detail::OutboxProblem;
use std::sync::Mutex;

#[derive(Default)]
struct Told(Mutex<Vec<(String, u64)>>);
impl ServiceReporter for Told {
    fn diagnosis_refused(&self, connection: &str, _: &DiagnosisRefusal, samples: u64) -> Result<()> {
        self.0.lock().unwrap().push((connection.into(), samples));
        Ok(())
    }
    fn collection(&self, _: &FleetCollectionEvent) -> Result<()> {
        Ok(())
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        Ok(())
    }
    fn source_notice(&self, _: &SourceNotice) -> Result<()> {
        Ok(())
    }
}

/// Every sample of a long incident can miss the same history.
#[tokio::test(start_paused = true)]
async fn an_operator_reads_once_a_day_that_a_database_has_diagnoses_without_an_answer() {
    let health = CollectorHealth::for_assignments(&super::super::startup_tests::inventory(), "alpha").unwrap();
    let (told, mut notice) = (Told::default(), RefusalNotice::default());
    let observed = ObservedReporter { health: &health, delegate: &told };
    let of = |connection: &str, samples| ((connection.to_owned(), DiagnosisRefusal::HistoryMissing), samples);
    for minute in 0..=24 * 60 {
        let mut refused = RefusedDiagnoses::from([of("orders", minute + 1)]);
        refused.extend((minute >= 30).then(|| of("billing", 1)));
        notice.update(&observed, refused).unwrap();
        tokio::time::advance(Duration::from_secs(60)).await;
    }
    let expected = [("orders", 1), ("billing", 1), ("orders", 24 * 60 + 1)].map(|(name, count)| (name.into(), count));
    assert_eq!(*told.0.lock().unwrap(), expected);
}

#[tokio::test(start_paused = true)]
async fn the_next_look_names_a_full_outbox_and_what_the_warehouse_lacks_in_the_health_state() {
    let root = tempfile::tempdir().unwrap();
    let admission = crate::collector::capture::test_capture_admission();
    let mut outbox = Outbox::create(admission, &root.path().join("outbox"), Default::default()).unwrap();
    outbox.recover().await.unwrap();
    let contract = || Contract::new("pipeline".into(), "alpha".into(), "file:test".into(), "a".repeat(64)).unwrap();
    let journal = |name: &str| DeliveryJournal::create(&root.path().join(name), contract()).unwrap().health_reader();
    let archive = FileObjects::at(&root.path().join("objects"));
    let sources = HealthSources {
        outbox: outbox.delivery(),
        recovery: Arc::new(ObjectRecoveryStore::create(archive, contract()).await.unwrap()),
        backlogs: Backlogs { archive: journal("archive"), analytical: journal("analytical") },
        columns: MissingColumns::known("Published.Purpose"),
        store: "ADX",
    };
    let health = CollectorHealth::for_assignments(&super::super::startup_tests::inventory(), "alpha").unwrap();
    let observed = ObservedReporter { health: &health, delegate: &Told::default() };
    let names_it = || health.readiness().unwrap().1.iter().any(|reason| reason.starts_with("outbox-full: "));
    let stop = CancellationToken::new();
    let watch = async {
        tokio::time::sleep(HEALTH_REFRESH_INTERVAL / 2).await;
        assert!(!names_it());
        assert!(outbox.refused_for_room(&OutboxProblem::CapturesFull.error()));
        tokio::time::sleep(HEALTH_REFRESH_INTERVAL).await;
        assert!(names_it());
        assert!(health.readiness().unwrap().1.contains(&"columns-missing: Published.Purpose\n".to_owned()));
        stop.cancel();
    };
    tokio::join!(sources.refresh(&observed, &stop), watch).0.unwrap();
}
