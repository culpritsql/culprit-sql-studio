//! Bind retained snapshot families to the native record union. Evidence owns source membership and coverage.
use super::{
    CollectionDescription, EvidenceFamily, ObjectDefinitionRecord, OwnStateObservation, ReplicationObservation,
    SnapshotDataset, StateSnapshotDescription, TelemetryRecord,
};
use crate::telemetry::WaitCounterBinding;
use culprit_evidence::original_projection::state::{CapturedRows, SnapshotEnvelope, SnapshotRow};
use culprit_protocol::settings::SettingObservation;
use culprit_protocol::{CollectionTarget, wait_semantics::WaitCounterObservation};

pub(super) type CapturedState<'a> = CapturedRows<'a, crate::Observation>;

impl SnapshotEnvelope for CollectionDescription {
    type Dataset = SnapshotDataset;

    fn snapshot(&self) -> Option<&StateSnapshotDescription> {
        self.observation.snapshot()
    }

    fn target(&self) -> &CollectionTarget {
        &self.target
    }
}

macro_rules! snapshot_row {
    ($row:ty, $variant:ident, $family:ident) => {
        impl SnapshotRow<TelemetryRecord> for $row {
            const FAMILY: EvidenceFamily = EvidenceFamily::$family;

            fn source_name(&self) -> &str {
                &self.source
            }

            fn member<'a>(_: &CollectionDescription, record: &'a TelemetryRecord) -> Option<&'a Self> {
                let TelemetryRecord::$variant(row) = record else { return None };
                row.is_valid().then_some(row)
            }
        }
    };
}

snapshot_row!(crate::Observation, Operational, OperationalSamples);
snapshot_row!(ObjectDefinitionRecord, ObjectDefinition, ObjectDefinitions);
snapshot_row!(ReplicationObservation, Replication, ReplicationSamples);
snapshot_row!(SettingObservation, Setting, SettingObservations);
snapshot_row!(OwnStateObservation, Tuning, TuningObservations);

/// A row of a stream whose rows keep no envelope: what the row holds tells its key.
pub(crate) trait KeyedRow: SnapshotRow<TelemetryRecord> {
    /// `None` is a row that no capture can hold.
    fn valid_key(&self) -> Option<String>;
}

impl KeyedRow for OwnStateObservation {
    fn valid_key(&self) -> Option<String> {
        self.is_valid().then(|| self.key())
    }
}

impl SnapshotRow<TelemetryRecord> for WaitCounterObservation {
    const FAMILY: EvidenceFamily = EvidenceFamily::WaitCounterSamples;

    fn source_name(&self) -> &str {
        &self.source
    }

    fn member<'a>(source: &CollectionDescription, record: &'a TelemetryRecord) -> Option<&'a Self> {
        let TelemetryRecord::WaitCounter(row) = record else { return None };
        (row.is_valid_for(source.target.engine()) && row.fits_source(source)).then_some(row)
    }
}
