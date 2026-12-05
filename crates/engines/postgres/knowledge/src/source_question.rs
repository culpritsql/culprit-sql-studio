//! A native question declares a finite read, separately from any host receipt authorizing it.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
#[serde(rename_all = "kebab-case")]
pub enum PostgresQuestion {
    TransactionMetadata,
}

impl PostgresQuestion {
    pub const ALL: &[Self] = &[Self::TransactionMetadata];

    pub fn prompt(self) -> String {
        match self {
            Self::TransactionMetadata => culprit_model::t!("view.transaction_metadata.title"),
        }
    }
}
