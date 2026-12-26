//! Session metadata is context. Its lifetimes, client claims and connection tokens do not identify a request owner.
use culprit_postgres_knowledge::family::activity_point::BackendSample;
use culprit_protocol::own_rows::Lends;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub type ActivitySessionContext = culprit_protocol::activity::ActivitySessionContext<SessionNativeContext>;

culprit_knowledge_roster::engine_sessions! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
    #[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    #[expect(clippy::large_enum_variant, reason = "a session holds it in a box of its own")]
    pub enum SessionNativeContext
}

impl SessionNativeContext {
    /// This client claim describes the reported application, independent of job execution authority.
    pub fn reported_agent_step(
        engine: &culprit_model::EngineId,
        client: &culprit_model::plan::ActivityClient,
    ) -> Option<culprit_mssql::agent_jobs::ReportedMssqlAgentStep> {
        crate::engines::native_spec_for_id(engine)
            .requests()
            .reports_sql_agent_step()
            .then(|| culprit_mssql::agent_jobs::ReportedMssqlAgentStep::from_client(client))?
    }

    pub fn client_database_oid(actor: &super::ActivityObservation) -> Option<&str> {
        let backend: &BackendSample = actor.session_context.as_deref()?.native.as_deref()?.lend()?;
        backend.client_database_oid()
    }
}

#[cfg(test)]
mod native_databases_tests;
#[cfg(test)]
mod tests;
