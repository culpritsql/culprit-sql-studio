//! Positive request-level evidence from YugabyteDB's local active-session-history samples.
use crate::telemetry::{CollectionDescription, SnapshotDataset};
use culprit_check_kit::incident_limit::Extent;
use culprit_model::ObservationBounds;
use culprit_protocol::TelemetryStream;

use culprit_yugabyte_knowledge::storage_wait::{YSQL_ASH_SOURCE, YsqlStorageWaitEvidence};

impl crate::Observation {
    /// From the first sample that shows a request in this wait to the last one.
    pub(in crate::telemetry) fn storage_wait_extent(&self, header: &CollectionDescription) -> Option<Extent> {
        Some(YsqlStorageWaitEvidence::from_original(header, self)?.extent())
    }
}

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
