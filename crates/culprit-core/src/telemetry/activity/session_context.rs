//! Session metadata is context. Its lifetimes, client claims and connection tokens do not identify a request owner.
use culprit_model::ActivityKey;
use culprit_protocol::activity::ActivitySession as _;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_mssql::activity::session_context::MssqlSessionContext;
use culprit_mysql_knowledge::session_context::MysqlSessionContext;
use culprit_postgres_knowledge::family::activity_point::BackendSample;

pub type ActivitySessionContext = culprit_protocol::activity::ActivitySessionContext<SessionNativeContext>;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[expect(clippy::large_enum_variant, reason = "a session holds it in a box of its own")]
pub enum SessionNativeContext {
    Mssql(MssqlSessionContext),
    Postgres(BackendSample),
    Mysql(MysqlSessionContext),
}

macro_rules! ask_the_engine {
    ($details:expr, $native:ident => $answer:expr) => {
        match $details {
            SessionNativeContext::Mssql($native) => $answer,
            SessionNativeContext::Postgres($native) => $answer,
            SessionNativeContext::Mysql($native) => $answer,
        }
    };
}

impl culprit_postgres_knowledge::backend_activity::CapturedBackend for SessionNativeContext {
    fn as_backend(&self) -> Option<&BackendSample> {
        match self {
            Self::Postgres(backend) => Some(backend),
            _ => None,
        }
    }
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
        use culprit_postgres_knowledge::backend_activity::CapturedBackend;
        actor.session_context.as_deref()?.native.as_deref()?.as_backend()?.client_database_oid()
    }

    pub(crate) fn redact_for_sharing(&mut self) {
        ask_the_engine!(self, native => native.redact_for_sharing())
    }
}

use culprit_protocol::activity::{NativeSessionDetails, RunKey, RunningRequest};

impl NativeSessionDetails for SessionNativeContext {
    fn fits_engine(&self, engine: &culprit_model::EngineId) -> bool {
        match self {
            Self::Mssql(_) => *engine == culprit_portable_roster::engine_ids::MSSQL,
            Self::Postgres(_) => BackendSample::fits_engine(engine),
            Self::Mysql(_) => *engine == culprit_portable_roster::engine_ids::MYSQL,
        }
    }
    fn is_valid_in(&self, context: &ActivitySessionContext, key: &ActivityKey, idle: bool) -> bool {
        match self {
            Self::Mssql(native) => native.is_valid_for(context, key, idle),
            Self::Postgres(native) => native.fits_session(context.lifecycle, key, idle),
            Self::Mysql(native) => native.is_valid_for(context.lifecycle, key, idle),
        }
    }

    fn has_established_generation(&self, key: &ActivityKey) -> bool {
        match self {
            Self::Mssql(native) => native.has_established_generation(key),
            Self::Postgres(_) => {
                culprit_postgres_knowledge::family::activity_point::key_has_established_generation(key)
            }
            Self::Mysql(native) => native.has_established_generation(key),
        }
    }

    fn open_transaction(&self) -> Option<&str> {
        ask_the_engine!(self, native => native.open_transaction())
    }

    fn last_request(&self) -> Option<(&str, &str)> {
        ask_the_engine!(self, native => native.last_request())
    }

    fn counted_waiters(&self) -> Option<culprit_protocol::activity::CountedWaiters> {
        ask_the_engine!(self, native => native.counted_waiters())
    }

    fn unseen_owner(&self, transaction: &str) -> Option<&culprit_model::derived_diagnosis::DerivedUnseen> {
        ask_the_engine!(self, native => native.unseen_owner(transaction))
    }

    fn history_name(&self) -> Option<culprit_model::NativeIdentity> {
        ask_the_engine!(self, native => native.history_name())
    }

    fn remembers_ended_work(&self) -> bool {
        ask_the_engine!(self, native => native.remembers_ended_work())
    }

    fn reserved_memory(&self) -> Option<culprit_model::Counter> {
        ask_the_engine!(self, native => native.reserved_memory())
    }

    fn transaction_log(&self) -> Option<culprit_protocol::activity::TransactionLog> {
        ask_the_engine!(self, native => native.transaction_log())
    }

    fn plan_id(&self) -> Option<&str> {
        ask_the_engine!(self, native => native.plan_id())
    }

    fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey> {
        ask_the_engine!(self, native => native.run_keys(request))
    }
}

#[cfg(test)]
mod native_databases_tests;
#[cfg(test)]
mod tests;
