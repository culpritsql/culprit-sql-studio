//! Native capture populations carried by the host's snapshot dataset tag.
use crate::facts::MysqlFact;
use culprit_model::{Result, SharedResourceKind};
use culprit_protocol::{
    CollectionStop, CollectionSubject, OperationalWindowRead, RetainedPointFamily, TelemetryStream,
    own_datasets::{OwnDatasets, ReadHeader},
    source_observation::CollectionSource,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Native acquisition identities, available before a provider has read its first row.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(rename = "MysqlDataset")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MysqlCaptureDataset {
    GroupReplication,
    RuntimeDistributions,
    Galera,
    SessionMemory,
}

impl<Row, Read, Focus> OwnDatasets for MysqlFact<Row, Read, Focus> {
    fn streams(_: MysqlCaptureDataset) -> &'static [TelemetryStream] {
        &[TelemetryStream::OperationalSamples]
    }

    fn validate_plain_subject(dataset: MysqlCaptureDataset, subject: &CollectionSubject) -> Result<()> {
        match dataset {
            MysqlCaptureDataset::Galera | MysqlCaptureDataset::GroupReplication
                if !matches!(subject, CollectionSubject::Shared { resource }
                    if resource.kind == SharedResourceKind::Instance) =>
            {
                Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
            }
            _ => Ok(()),
        }
    }

    fn permits_plain_capture(_: MysqlCaptureDataset) -> bool {
        true
    }

    fn retained_point_family(dataset: MysqlCaptureDataset) -> Option<RetainedPointFamily> {
        match dataset {
            MysqlCaptureDataset::GroupReplication | MysqlCaptureDataset::Galera => {
                Some(RetainedPointFamily::ReplicationGroup)
            }
            MysqlCaptureDataset::RuntimeDistributions | MysqlCaptureDataset::SessionMemory => None,
        }
    }

    fn admits_incident_original(dataset: MysqlCaptureDataset) -> bool {
        matches!(dataset, MysqlCaptureDataset::Galera | MysqlCaptureDataset::GroupReplication)
    }

    fn window_read(dataset: MysqlCaptureDataset) -> Option<OperationalWindowRead> {
        (dataset == MysqlCaptureDataset::SessionMemory).then_some(OperationalWindowRead::SessionMemory)
    }

    fn names_spilled_statements(_: MysqlCaptureDataset) -> bool {
        false
    }

    /// Reads of a group or a cluster record which member answered. One that recorded nothing has no place.
    fn place_fits<Host: From<MysqlCaptureDataset> + PartialEq>(
        dataset: MysqlCaptureDataset,
        _: &impl CollectionSource,
        _: ReadHeader<'_, Host>,
    ) -> Option<bool> {
        match dataset {
            MysqlCaptureDataset::GroupReplication | MysqlCaptureDataset::Galera => Some(false),
            MysqlCaptureDataset::RuntimeDistributions | MysqlCaptureDataset::SessionMemory => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Facts = MysqlFact<(), (), ()>;

    #[test]
    fn only_session_memory_populates_the_session_window() {
        let session = MysqlCaptureDataset::SessionMemory;
        assert!(Facts::window_read(session) == Some(OperationalWindowRead::SessionMemory));
        for other in [
            MysqlCaptureDataset::GroupReplication,
            MysqlCaptureDataset::RuntimeDistributions,
            MysqlCaptureDataset::Galera,
        ] {
            assert!(Facts::window_read(other).is_none(), "{other:?}");
        }
    }
}
