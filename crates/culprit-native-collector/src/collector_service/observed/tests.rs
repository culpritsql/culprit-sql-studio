use super::*;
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
