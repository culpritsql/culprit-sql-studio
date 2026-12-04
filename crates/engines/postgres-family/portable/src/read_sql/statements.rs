//! The bounded statement definition and its native row identity.

use culprit_model::Counter;

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementIdentity {
    pub database_oid: u32,
    pub user_oid: u32,
    pub query_id: i64,
    pub top_level: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementDefinition {
    pub identity: StatementIdentity,
    pub text: Option<String>,
    pub text_bytes: Option<Counter>,
}
