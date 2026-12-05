//! Native capture populations carried by the host's snapshot dataset tag.
use culprit_model::{Result, SharedResourceKind};
use culprit_protocol::{
    CollectionStop, CollectionSubject, OperationalWindowRead, RetainedPointFamily, TelemetryStream,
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
impl MysqlCaptureDataset {
    pub fn streams(self) -> &'static [TelemetryStream] {
        &[TelemetryStream::OperationalSamples]
    }

    pub fn validate_plain_subject(self, subject: &CollectionSubject) -> Result<()> {
        match self {
            Self::Galera | Self::GroupReplication if !matches!(subject, CollectionSubject::Shared {resource} if resource.kind == SharedResourceKind::Instance) => {
                Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
            }
            _ => Ok(()),
        }
    }

    pub fn partition_verdict(self) -> Option<bool> {
        match self {
            Self::GroupReplication | Self::Galera => Some(false),
            Self::RuntimeDistributions | Self::SessionMemory => None,
        }
    }

    pub fn retained_point_family(self) -> Option<RetainedPointFamily> {
        match self {
            Self::GroupReplication | Self::Galera => Some(RetainedPointFamily::ReplicationGroup),
            _ => None,
        }
    }

    pub fn admits_incident_original(self) -> bool {
        matches!(self, Self::Galera | Self::GroupReplication)
    }

    pub fn warehouse_operational_read(self) -> Option<OperationalWindowRead> {
        (self == Self::SessionMemory).then_some(crate::warehouse_replay::SESSION_MEMORY_READ)
    }
}
