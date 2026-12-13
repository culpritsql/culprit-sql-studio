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
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum PostgresQuestion {
    TransactionMetadata,
}

impl PostgresQuestion {
    pub const ALL: &[Self] = &[Self::TransactionMetadata];
}

/// CSV log columns are positional. Require the declared layout instead of inferring a layout from row contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PostgresLogFormat {
    /// PostgreSQL 15 and later `jsonlog`: one native JSON object per record.
    Json,
    /// PostgreSQL 13's documented 24-column `csvlog`, without leader PID and query ID.
    Csv13,
    /// PostgreSQL 14 and later's documented 26-column `csvlog`, including leader PID and query ID.
    Csv,
}
