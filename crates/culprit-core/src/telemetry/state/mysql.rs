use super::*;
/// Native acquisition identities, available before a provider has read its first row.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum MysqlDataset {
    GroupReplication,
    RuntimeDistributions,
    Galera,
    SessionMemory,
}
impl MysqlDataset {
    pub(super) fn streams(self) -> &'static [TelemetryStream] {
        &[TelemetryStream::OperationalSamples]
    }
}

impl MysqlDataset {
    pub(in crate::telemetry) fn validate_plain_subject(self, subject: &CollectionSubject) -> Result<()> {
        match self {
            Self::Galera | Self::GroupReplication if !matches!(subject, CollectionSubject::Shared {resource} if resource.kind == SharedResourceKind::Instance) => {
                Err(crate::locate_error!(CollectionStop::InvalidPage.error()))
            }
            _ => Ok(()),
        }
    }
}

impl MysqlDataset {
    pub(in crate::telemetry) fn partition_verdict(self) -> Option<bool> {
        match self {
            Self::GroupReplication | Self::Galera => Some(false),
            Self::RuntimeDistributions | Self::SessionMemory => None,
        }
    }
}

impl MysqlDataset {
    pub(super) fn retained_point_family(self) -> Option<RetainedPointFamily> {
        match self {
            Self::GroupReplication | Self::Galera => Some(RetainedPointFamily::ReplicationGroup),
            _ => None,
        }
    }
}
