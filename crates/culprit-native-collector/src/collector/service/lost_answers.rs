//! What the analysis lost: a sample or a question without an answer, evidence that nobody can use, and work that failed.
use crate::collector::outbox::{OutboxDelivery, RefusedDiagnoses, RefusedSamples};
use culprit_collector::service::ServiceReporter;
use culprit_model::Result;
use culprit_protocol::RefusalCause;
use std::{collections::BTreeMap, time::Duration};
use tokio::time::Instant;

const REMINDER: Duration = Duration::from_secs(24 * 3_600);

/// Tells the operator what the analysis lost. Whatever runs the analysis tells it through this.
#[derive(Default)]
pub struct LostAnswers {
    told: BTreeMap<(String, RefusalCause), (u64, Instant)>,
}

impl LostAnswers {
    /// Tells what was lost since the last call.
    pub fn tell(&mut self, outbox: &OutboxDelivery, reporter: &dyn ServiceReporter) -> Result<()> {
        self.refused(outbox.refused_diagnoses(), reporter)?;
        for (observation, rule) in outbox.take_quarantined() {
            reporter.capture_quarantined(&observation, rule.as_ref())?;
        }
        for work in outbox.records().take_untold() {
            reporter.work_failed(&work)?;
        }
        for evidence in outbox.take_unusable() {
            reporter.evidence_unusable(&evidence)?;
        }
        Ok(())
    }

    /// Once per connection and cause, and again a day later if there are more by then. Lost history can touch every
    /// sample of a database for as long as an incident lasts, and a broken rule every new incident.
    fn refused(&mut self, refused: RefusedDiagnoses, reporter: &dyn ServiceReporter) -> Result<()> {
        for (key, RefusedSamples { samples, newest }) in refused {
            if self.told.get(&key).is_none_or(|(told, at)| *told != samples && at.elapsed() >= REMINDER) {
                reporter.diagnosis_refused(&key.0, &newest, samples)?;
                self.told.insert(key, (samples, Instant::now()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::{capture::test_capture_admission, outbox::Outbox};
    use culprit_protocol::DiagnosisRefusal;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Told(Mutex<Vec<(String, DiagnosisRefusal, u64)>>);
    impl ServiceReporter for Told {
        fn diagnosis_refused(&self, connection: &str, refusal: &DiagnosisRefusal, samples: u64) -> Result<()> {
            self.0.lock().unwrap().push((connection.into(), refusal.clone(), samples));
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

    fn outbox(root: &tempfile::TempDir) -> OutboxDelivery {
        Outbox::create(test_capture_admission(), &root.path().join("outbox"), Default::default()).unwrap().delivery()
    }

    /// Every sample of a long incident can miss the same history.
    #[tokio::test(start_paused = true)]
    async fn an_operator_reads_once_a_day_that_a_database_has_diagnoses_without_an_answer() {
        let root = tempfile::tempdir().unwrap();
        let (outbox, told, mut lost) = (outbox(&root), Told::default(), LostAnswers::default());
        for minute in 0..=24 * 60 {
            outbox.lose_answers("orders", [DiagnosisRefusal::HistoryMissing]);
            if minute == 30 {
                outbox.lose_answers("billing", [DiagnosisRefusal::HistoryMissing]);
            }
            lost.tell(&outbox, &told).unwrap();
            tokio::time::advance(Duration::from_secs(60)).await;
        }
        let expected = [("orders", 1), ("billing", 1), ("orders", 24 * 60 + 1)]
            .map(|(connection, samples)| (connection.into(), DiagnosisRefusal::HistoryMissing, samples));
        assert_eq!(*told.0.lock().unwrap(), expected);
    }

    /// A broken rule can hit every incident there is. This is kept and told for as long as the collector runs.
    #[tokio::test(start_paused = true)]
    async fn a_thousand_incidents_that_break_one_rule_are_one_entry_and_one_message_a_day() {
        let root = tempfile::tempdir().unwrap();
        let (outbox, told, mut lost) = (outbox(&root), Told::default(), LostAnswers::default());
        let refused = |incident: u64, rule: &str| DiagnosisRefusal::Incident {
            incident: format!("incident-{incident}"),
            rule: Some(rule.into()),
        };
        for incident in 1..=1_000 {
            outbox.lose_answers("orders", [refused(incident, "first.rs:7")]);
            lost.tell(&outbox, &told).unwrap();
        }
        assert_eq!((outbox.refused_diagnoses().len(), lost.told.len()), (1, 1));
        tokio::time::advance(REMINDER - Duration::from_secs(1)).await;
        lost.tell(&outbox, &told).unwrap();
        assert_eq!(*told.0.lock().unwrap(), [("orders".into(), refused(1, "first.rs:7"), 1)]);
        tokio::time::advance(Duration::from_secs(1)).await;
        lost.tell(&outbox, &told).unwrap();
        assert_eq!(told.0.lock().unwrap()[1..], [("orders".into(), refused(1_000, "first.rs:7"), 1_000)]);

        // Another rule is another mistake, and two incidents of one sample are one sample.
        let sample = [refused(1_001, "second.rs:9"), refused(1_002, "second.rs:9")];
        outbox.lose_answers("orders", sample);
        lost.tell(&outbox, &told).unwrap();
        assert_eq!(told.0.lock().unwrap()[2..], [("orders".into(), refused(1_002, "second.rs:9"), 1)]);
    }
}
