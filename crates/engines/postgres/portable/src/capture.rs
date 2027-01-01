//! Wire identities used to request a native read. Knowledge owns their read and admission rules.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Native acquisition identities, available before a connection has returned any rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum PostgresDataset {
    TransactionMetadata,
    SubscriptionWriters,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum PostgresQuestion {
    TransactionMetadata,
    /// Who else writes to the tables of a subscription that has stopped.
    SubscriptionWriters,
}

impl PostgresQuestion {
    pub const ALL: &[Self] = &[Self::TransactionMetadata, Self::SubscriptionWriters];
}
