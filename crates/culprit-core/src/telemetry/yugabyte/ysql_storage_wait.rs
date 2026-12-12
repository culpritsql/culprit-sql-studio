//! Positive request-level evidence from YugabyteDB's local active-session-history samples.
use crate::telemetry::{CollectionDescription, SnapshotDataset};
use culprit_model::ObservationBounds;
use culprit_protocol::TelemetryStream;

pub use culprit_yugabyte_knowledge::storage_wait::{
    YSQL_ASH_SOURCE, YsqlStorageOperation, YsqlStorageRequest, YsqlStorageWaitEvidence,
};

pub trait StorageWaitObservation: Sized {
    fn observation(&self, from: &str, until: &str) -> Option<crate::Observation>;
    fn from_original(header: &CollectionDescription, row: &crate::Observation) -> Option<Self>;
}
impl StorageWaitObservation for YsqlStorageWaitEvidence {
    fn observation(&self, from: &str, until: &str) -> Option<crate::Observation> {
        let counters = self.counters(from, until)?;
        Some(crate::Observation::sample(
            YSQL_ASH_SOURCE,
            counters.key().ok()?,
            crate::ObservationBody::CounterSet(Box::new(counters)),
        ))
    }
    fn from_original(header: &CollectionDescription, row: &crate::Observation) -> Option<Self> {
        let snapshot = header.observation.snapshot()?;
        if snapshot.dataset != SnapshotDataset::Operational
            || !snapshot.accepts(TelemetryStream::OperationalSamples, &row.source)
        {
            return None;
        }
        Self::from_counters(
            &header.target,
            &header.partition,
            &header.source,
            ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)?,
            row.plain_counter_sample(YSQL_ASH_SOURCE)?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{StorageWaitObservation, YsqlStorageWaitEvidence};
    use crate::{MeasurementScope, telemetry::TelemetryRecord};

    #[test]
    fn replay_requires_the_original_sample_envelope() {
        let (source, rows) = crate::evidence::test_support::ysql_storage_wait_evidence();
        let [TelemetryRecord::Operational(row)] = rows.as_slice() else { panic!() };
        let accepts = |sample: &crate::Observation| YsqlStorageWaitEvidence::from_original(&source, sample).is_some();
        assert!(accepts(row));
        assert!(!accepts(&row.clone().with_scope(MeasurementScope::Database)));
        assert!(!accepts(&row.clone().with_identity(culprit_model::NativeIdentity::new("other"))));
        let mut wrong = row.clone();
        wrong.key.push('0');
        assert!(!accepts(&wrong));
    }
}
