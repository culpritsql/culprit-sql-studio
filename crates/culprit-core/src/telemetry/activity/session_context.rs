//! Session metadata is context. Its lifetimes, client claims and connection tokens do not identify a request owner.
use super::{ActivityKey, Deserialize, Serialize, TS};

pub use culprit_mssql::activity::session_context::{
    MssqlIdleSessionConnection, MssqlSessionContext, MssqlSessionTimeTokens,
};
mod postgres;
pub use culprit_mysql_knowledge::session_context::MysqlSessionContext;
pub use postgres::PostgresSessionContext;

pub use culprit_model::identity::SessionLifecycle;

pub type ActivitySessionContext = culprit_protocol::activity::ActivitySessionContext<SessionNativeContext>;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum SessionNativeContext {
    Mssql(MssqlSessionContext),
    Postgres(PostgresSessionContext),
    Mysql(MysqlSessionContext),
}

impl SessionNativeContext {
    pub(crate) fn fits_engine(&self, engine: &crate::EngineId) -> bool {
        match self {
            Self::Mssql(_) => *engine == crate::engine_ids::MSSQL,
            Self::Postgres(_) => crate::engines::admission_ids::pg_format_owner(engine),
            Self::Mysql(_) => *engine == crate::engine_ids::MYSQL,
        }
    }
}

use culprit_protocol::activity::NativeSessionDetails;

impl NativeSessionDetails for SessionNativeContext {
    fn is_valid_in(&self, context: &ActivitySessionContext, key: &ActivityKey, idle: bool) -> bool {
        match self {
            Self::Mssql(native) => native.is_valid_for(context, key, idle),
            Self::Postgres(native) => native.is_valid_for(context, key, idle),
            Self::Mysql(native) => native.is_valid_for(context.lifecycle, key, idle),
        }
    }

    fn has_established_generation(&self, key: &ActivityKey) -> bool {
        match self {
            Self::Mssql(native) => native.has_established_generation(key),
            Self::Postgres(native) => native.has_established_generation(key),
            Self::Mysql(native) => native.has_established_generation(key),
        }
    }
}

#[cfg(test)]
mod native_databases_tests;
#[cfg(test)]
mod tests;
