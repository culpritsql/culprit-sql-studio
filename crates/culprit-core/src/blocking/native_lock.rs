//! What each engine recorded about the lock that a request waits for, and what that lock is about.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

culprit_knowledge_roster::engine_locks! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
    #[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    pub enum NativeLockEvidence;

    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
    #[serde(tag = "kind", content = "native", rename_all = "kebab-case", deny_unknown_fields)]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    pub enum NativeLockResource
}
