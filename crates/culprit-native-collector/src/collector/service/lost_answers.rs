//! What the analysis lost: a sample or a question without an answer, and evidence that nobody can use.
use crate::collector::outbox::{OutboxDelivery, RefusedDiagnoses};
use culprit_collector::service::ServiceReporter;
use culprit_model::Result;
use culprit_protocol::DiagnosisRefusal;
use std::{collections::BTreeMap, time::Duration};
use tokio::time::Instant;

const REMINDER: Duration = Duration::from_secs(24 * 3_600);

/// Tells the operator what the analysis lost. Whatever runs the analysis tells it through this.
#[derive(Default)]
pub struct LostAnswers {
    told: BTreeMap<(String, DiagnosisRefusal), (u64, Instant)>,
}

impl LostAnswers {
    /// Tells what was lost since the last call.
    pub fn tell(&mut self, outbox: &OutboxDelivery, reporter: &dyn ServiceReporter) -> Result<()> {
        self.refused(outbox.refused_diagnoses(), reporter)?;
        for (observation, rule) in outbox.take_quarantined() {
            reporter.capture_quarantined(&observation, rule.as_ref())?;
        }
        for evidence in outbox.take_unusable() {
            reporter.evidence_unusable(&evidence)?;
        }
        Ok(())
    }

    /// Once per connection and reason, and again a day later if there are more by then. Lost history can touch every
    /// sample of a database for as long as an incident lasts.
    fn refused(&mut self, refused: RefusedDiagnoses, reporter: &dyn ServiceReporter) -> Result<()> {
        for (key, samples) in refused {
            if self.told.get(&key).is_none_or(|(told, at)| *told != samples && at.elapsed() >= REMINDER) {
                reporter.diagnosis_refused(&key.0, &key.1, samples)?;
                self.told.insert(key, (samples, Instant::now()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Told(Mutex<Vec<(String, u64)>>);
    impl ServiceReporter for Told {
        fn diagnosis_refused(&self, connection: &str, _: &DiagnosisRefusal, samples: u64) -> Result<()> {
            self.0.lock().unwrap().push((connection.into(), samples));
            Ok(())
        }
        fn collection(&self, _: &culprit_protocol::FleetCollectionEvent) -> Result<()> {
            unreachable!("nothing collects")
        }
        fn delivery(
            &self,
            _: Option<&culprit_protocol::DeliveryEntry>,
            _: Result<culprit_protocol::DeliveryEntry>,
        ) -> Result<()> {
            unreachable!("nothing delivers")
        }
        fn source_notice(&self, _: &crate::collector::service::SourceNotice) -> Result<()> {
            unreachable!("nothing collects")
        }
    }

    /// Every sample of a long incident can miss the same history.
    #[tokio::test(start_paused = true)]
    async fn an_operator_reads_once_a_day_that_a_database_has_diagnoses_without_an_answer() {
        let (told, mut lost) = (Told::default(), LostAnswers::default());
        let of = |connection: &str, samples| ((connection.to_owned(), DiagnosisRefusal::HistoryMissing), samples);
        for minute in 0..=24 * 60 {
            let mut refused = RefusedDiagnoses::from([of("orders", minute + 1)]);
            refused.extend((minute >= 30).then(|| of("billing", 1)));
            lost.refused(refused, &told).unwrap();
            tokio::time::advance(Duration::from_secs(60)).await;
        }
        let expected =
            [("orders", 1), ("billing", 1), ("orders", 24 * 60 + 1)].map(|(name, count)| (name.into(), count));
        assert_eq!(*told.0.lock().unwrap(), expected);
    }
}
