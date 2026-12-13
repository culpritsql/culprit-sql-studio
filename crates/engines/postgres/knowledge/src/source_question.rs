//! A native question declares a finite read, separately from any host receipt authorizing it.
use culprit_model::{i18n::Message, message};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
#[serde(rename_all = "kebab-case")]
pub enum PostgresQuestion {
    TransactionMetadata,
}

/// Native acquisition identities, available before a connection has returned any rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
#[serde(rename_all = "kebab-case")]
pub enum PostgresDataset {
    TransactionMetadata,
}

impl PostgresDataset {
    pub fn retained_point_family(self) -> culprit_protocol::RetainedPointFamily {
        match self {
            Self::TransactionMetadata => culprit_protocol::RetainedPointFamily::TransactionMetadata,
        }
    }

    pub fn streams(self) -> &'static [culprit_protocol::TelemetryStream] {
        match self {
            Self::TransactionMetadata => &[culprit_protocol::TelemetryStream::OperationalSamples],
        }
    }
}

impl PostgresQuestion {
    pub const ALL: &[Self] = &[Self::TransactionMetadata];

    pub const fn prompt(self) -> fn() -> Message {
        match self {
            Self::TransactionMetadata => || message!("view.transaction_metadata.title"),
        }
    }

    pub const fn dataset(self) -> PostgresDataset {
        match self {
            Self::TransactionMetadata => PostgresDataset::TransactionMetadata,
        }
    }
}
