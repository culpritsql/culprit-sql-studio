use super::*;
/// Native acquisition identities, available before a provider has read its first row.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum PostgresDataset {
    TransactionMetadata,
}
impl PostgresDataset {
    pub(super) fn streams(self) -> &'static [TelemetryStream] {
        &[TelemetryStream::OperationalSamples]
    }
}

impl PostgresDataset {
    pub(super) fn retained_point_family(self) -> RetainedPointFamily {
        match self {
            Self::TransactionMetadata => RetainedPointFamily::TransactionMetadata,
        }
    }
}
