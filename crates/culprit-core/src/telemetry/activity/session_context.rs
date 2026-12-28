//! Session metadata is context. Its lifetimes, client claims and connection tokens do not identify a request owner.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub type ActivitySessionContext = culprit_protocol::activity::ActivitySessionContext<SessionNativeContext>;

culprit_knowledge_roster::engine_sessions! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
    #[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    pub enum SessionNativeContext
}

impl SessionNativeContext {
    /// This client claim describes the reported application, independent of job execution authority.
    pub fn reported_client_step(
        engine: &culprit_model::EngineId,
        client: &culprit_model::plan::ActivityClient,
    ) -> Option<(String, String)> {
        crate::own_policies(engine).jobs.and_then(|jobs| (jobs.reported_client_step)?(client))
    }
}

#[cfg(test)]
mod native_databases_tests;
#[cfg(test)]
mod tests;
