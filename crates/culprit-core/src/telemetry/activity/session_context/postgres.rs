use super::{ActivityKey, ActivitySessionContext, Deserialize, Serialize, SessionNativeContext, TS};
use crate::telemetry::ActivityObservation;
use culprit_model::identity::SessionLifecycle;

/// Already-acquired pg_stat_activity backend metadata. Database OID is bound to this backend's native row.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(validate = Self::validate_admission_context)]
pub struct PostgresSessionContext {
    #[serde(deserialize_with = "Option::deserialize")]
    pub database_oid: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub database_name: Option<String>,
    /// Original backend_type; active state does not distinguish clients from parallel/internal workers.
    #[serde(deserialize_with = "Option::deserialize")]
    pub backend_type: Option<String>,
}
impl PostgresSessionContext {
    pub(super) fn visit_sensitive(&self, visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str)) {
        culprit_model::redact::visit_database_name(self.database_name.as_deref(), visit);
    }

    pub(super) fn redact_for_sharing(&mut self, lookup: &culprit_model::StampLookup<'_>) {
        culprit_model::redact::redact_database_name(&mut self.database_name, lookup);
    }

    fn validate_admission_context(
        &self,
        visitor: &mut culprit_model::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        visitor.check_context(crate::engines::admission_ids::pg_format_owner)
    }

    pub fn client_database_oid(actor: &ActivityObservation) -> Option<&str> {
        let SessionNativeContext::Postgres(session) = actor.session_context.as_deref()?.native.as_deref()? else {
            return None;
        };
        if session.is_client_backend() { session.database_oid.as_deref() } else { None }
    }

    pub fn lifecycle(idle: bool) -> SessionLifecycle {
        if idle { SessionLifecycle::Idle } else { SessionLifecycle::Running }
    }
    pub fn is_client_backend(&self) -> bool {
        culprit_postgres_knowledge::family::activity_point::is_client_backend(self.backend_type.as_deref())
    }
    pub(super) fn is_valid_for(&self, context: &ActivitySessionContext, key: &ActivityKey, idle: bool) -> bool {
        culprit_postgres_knowledge::family::activity_point::valid_backend(
            self.database_oid.as_deref(),
            self.database_name.as_deref(),
            self.backend_type.as_deref(),
            key,
        ) && context.lifecycle == Self::lifecycle(idle)
    }

    pub fn has_established_generation(&self, key: &ActivityKey) -> bool {
        culprit_postgres_knowledge::family::activity_point::key_has_established_generation(key)
    }
}
