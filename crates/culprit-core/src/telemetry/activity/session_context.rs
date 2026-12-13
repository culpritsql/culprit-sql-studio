//! Session metadata is context. Its lifetimes, client claims and connection tokens do not identify a request owner.
use super::{Deserialize, Serialize, TS};
use culprit_model::ActivityKey;

use culprit_mssql::activity::session_context::MssqlSessionContext;
use culprit_mysql_knowledge::session_context::MysqlSessionContext;
use culprit_postgres_knowledge::family::activity_point::BackendSample;

pub type ActivitySessionContext = culprit_protocol::activity::ActivitySessionContext<SessionNativeContext>;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(validate = Self::validate_admission_context)]
pub enum SessionNativeContext {
    Mssql(MssqlSessionContext),
    Postgres(BackendSample),
    Mysql(MysqlSessionContext),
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
    fn validate_admission_context(
        &self,
        visitor: &mut culprit_model::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        if matches!(self, Self::Postgres(_)) {
            visitor.check_context(crate::engines::admission_ids::pg_format_owner)?;
        }
        Ok(())
    }

    pub fn client_database_oid(actor: &super::ActivityObservation) -> Option<&str> {
        use culprit_postgres_knowledge::backend_activity::CapturedBackend;
        actor.session_context.as_deref()?.native.as_deref()?.as_backend()?.client_database_oid()
    }

    pub(crate) fn visit_sensitive(&self, visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str)) {
        match self {
            Self::Mssql(native) => native.visit_sensitive(visit),
            Self::Postgres(native) => native.visit_sensitive(visit),
            Self::Mysql(native) => native.visit_sensitive(visit),
        }
    }

    pub(crate) fn redact_for_sharing(&mut self, lookup: &culprit_model::StampLookup<'_>) {
        match self {
            Self::Mssql(native) => native.redact_for_sharing(lookup),
            Self::Postgres(native) => native.redact_for_sharing(lookup),
            Self::Mysql(native) => native.redact_for_sharing(lookup),
        }
    }
}

use culprit_protocol::activity::NativeSessionDetails;

impl NativeSessionDetails for SessionNativeContext {
    fn fits_engine(&self, engine: &culprit_model::EngineId) -> bool {
        match self {
            Self::Mssql(_) => *engine == culprit_portable_roster::engine_ids::MSSQL,
            Self::Postgres(_) => crate::engines::admission_ids::pg_format_owner(engine),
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
}

#[cfg(test)]
mod native_databases_tests;
#[cfg(test)]
mod tests;
