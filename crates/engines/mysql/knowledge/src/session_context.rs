use crate::reads::NativeEvidenceRow;
use culprit_model::{
    ActivityKey, Counter, Result,
    identity::{SessionLifecycle, valid_activity_label},
};
use culprit_protocol::activity::{RunKey, RunningRequest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const MAX_NATIVE_DATABASE_NAME_BYTES: usize = 512;

/// Existing performance_schema.threads metadata. Default database is a mutable session setting, not request schema.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, validate = Self::validate_admission_context)]
pub struct MysqlSessionContext {
    #[serde(deserialize_with = "Option::deserialize")]
    pub default_database: Option<String>,
    /// Native CURRENT_SCHEMA only for a bound current event, never an idle row's retained previous event.
    #[serde(deserialize_with = "Option::deserialize")]
    pub request_schema: Option<String>,
    /// Original TYPE; a thread identifier alone does not establish a client participant.
    #[serde(deserialize_with = "Option::deserialize")]
    pub thread_type: Option<String>,
    /// Original server instrument NAME, independent of client program/login labels.
    #[serde(deserialize_with = "Option::deserialize")]
    pub thread_name: Option<String>,
    /// How long the last statement of a session took that runs nothing. The server keeps it until the next one.
    #[serde(deserialize_with = "Option::deserialize")]
    pub last_statement_ms: Option<Counter>,
}
impl MysqlSessionContext {
    /// What a session does, and how long ago its last statement ended if it does nothing.
    pub fn phase(point: &crate::activity::MysqlActivityPoint) -> (SessionLifecycle, Option<Counter>) {
        let ended = point.session_context.last_statement_ended_ms(point.last_request_age_ms);
        (Self::lifecycle(point.idle, point.key.request.is_some()), ended)
    }

    /// How long ago the last statement ended, if it began this long ago.
    fn last_statement_ended_ms(&self, began: Option<Counter>) -> Option<Counter> {
        // The time since it began is in whole seconds, so it can be a little shorter than the statement.
        Some(Counter::new(began?.get().saturating_sub(self.last_statement_ms?.get())))
    }

    /// The server doesn't name the plan of a statement that still runs.
    pub fn plan_id(&self) -> Option<&str> {
        None
    }

    /// The server measures each statement on its own, also one in a procedure.
    pub fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey> {
        RunKey::of_statement(request.query_hash).into_iter().collect()
    }

    pub fn census_databases(&self) -> (Option<&str>, Option<&str>, Option<&str>) {
        (None, self.default_database.as_deref(), None)
    }

    pub fn client_database(
        &self,
        command: Option<&str>,
    ) -> Option<culprit_protocol::reports::session_census_report::SessionClientDatabase> {
        use culprit_protocol::reports::session_census_report::SessionClientDatabase;
        if !self.is_client_thread(command) {
            return None;
        }
        Some(SessionClientDatabase::CurrentDefault { name: self.default_database.clone()? })
    }

    pub fn append_census_fields(
        &self,
        fields: &mut Vec<culprit_protocol::reports::session_census_report::SessionCensusField>,
    ) {
        use culprit_model::t;
        use culprit_protocol::reports::session_census_report::SessionCensusField as Field;
        fields.extend([
            Field::text("thread_type", t!("view.session_census.field.thread_type"), self.thread_type.clone()),
            Field::text("thread_name", t!("view.session_census.field.thread_name"), self.thread_name.clone()),
            Field::text(
                "session_default_schema",
                t!("view.session_census.field.default_schema"),
                self.default_database.clone(),
            ),
            Field::text(
                "current_statement_schema",
                t!("view.session_census.field.request_schema"),
                self.request_schema.clone(),
            ),
        ]);
    }

    pub fn redact_for_sharing(&mut self) {
        culprit_model::hide_secrets(&mut self.default_database);
        culprit_model::hide_secrets(&mut self.request_schema);
    }

    fn validate_admission_context(
        &self,
        visitor: &mut culprit_model::engine_owners::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::engine_owners::OwnerWalkResult {
        visitor.check_or_claim_owner(&crate::ID)
    }

    pub fn from_native(row: &impl NativeEvidenceRow, current_request: bool) -> Result<Self> {
        let request_schema = row.native_text("request_db")?;
        Ok(Self {
            default_database: row.native_text("db")?,
            request_schema: current_request.then_some(request_schema).flatten(),
            thread_type: row.native_text("thread_type")?,
            thread_name: row.native_text("thread_name")?,
            last_statement_ms: None,
        })
    }

    pub fn lifecycle(idle: bool, current_request: bool) -> SessionLifecycle {
        if idle {
            SessionLifecycle::Idle
        } else if current_request {
            SessionLifecycle::Running
        } else {
            SessionLifecycle::Unknown
        }
    }
    pub fn is_client_thread(&self, command: Option<&str>) -> bool {
        self.thread_type.as_deref() == Some("FOREGROUND")
            && self.thread_name.as_deref() == Some("thread/sql/one_connection")
            && matches!(command, Some("Query" | "Execute" | "Sleep"))
    }
    pub fn is_valid_for(&self, lifecycle: SessionLifecycle, key: &ActivityKey, idle: bool) -> bool {
        self.default_database
            .as_deref()
            .is_none_or(|value| !value.is_empty() && value.len() <= MAX_NATIVE_DATABASE_NAME_BYTES)
            && self.request_schema.as_deref().is_none_or(|value| {
                key.request.is_some() && !value.is_empty() && value.len() <= MAX_NATIVE_DATABASE_NAME_BYTES
            })
            && self.thread_type.as_deref().is_none_or(valid_activity_label)
            && self.thread_name.as_deref().is_none_or(valid_activity_label)
            && (idle || self.last_statement_ms.is_none())
            && positive(&key.session.id)
            && positive(&key.session.generation)
            && key.request.as_ref().is_none_or(|request| {
                native_unsigned(&request.id).is_some() && native_unsigned(&request.generation).is_some()
            })
            && lifecycle == Self::lifecycle(idle, key.request.is_some())
    }
    pub fn has_established_generation(&self, key: &ActivityKey) -> bool {
        Self::key_has_established_generation(key)
    }

    pub fn key_has_established_generation(key: &ActivityKey) -> bool {
        key.is_valid() && positive(&key.session.generation)
    }
}
impl culprit_protocol::activity::SingleEngineSession for MysqlSessionContext {}

impl culprit_protocol::activity::ActivitySession for MysqlSessionContext {
    fn is_valid(&self, key: &ActivityKey, idle: bool) -> bool {
        self.is_valid_for(Self::lifecycle(idle, key.request.is_some()), key, idle)
    }

    fn has_session_generation_authority(&self, key: &ActivityKey) -> bool {
        self.has_established_generation(key)
    }

    /// The poll reads nothing about transactions.
    fn open_transaction(&self) -> Option<&str> {
        None
    }

    /// The digest names a statement everywhere, and the row already has it.
    fn history_name(&self) -> Option<culprit_model::NativeIdentity> {
        None
    }

    /// The question about a wait reads only the sessions that are still there.
    fn remembers_ended_work(&self) -> bool {
        false
    }

    fn reserved_memory(&self) -> Option<culprit_model::Counter> {
        None
    }

    fn transaction_log(&self) -> Option<culprit_protocol::activity::TransactionLog> {
        None
    }

    fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey> {
        Self::run_keys(self, request)
    }
}

fn positive(value: &str) -> bool {
    native_unsigned(value).is_some_and(|value| value > 0)
}

fn native_unsigned(value: &str) -> Option<u64> {
    value.parse::<u64>().ok().filter(|number| number.to_string() == value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::NativeActivityIdentity;
    use culprit_protocol::activity::ActivitySession;

    #[test]
    fn mysql_session_generation_authority_requires_established_positive_generation() {
        let context = MysqlSessionContext {
            default_database: Some("orders".into()),
            request_schema: None,
            thread_type: Some("FOREGROUND".into()),
            thread_name: Some("thread/sql/one_connection".into()),
            last_statement_ms: None,
        };
        let key = |generation: &str| ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: generation.into() },
            request: None,
            transaction: None,
        };
        assert!(context.has_session_generation_authority(&key("1001")));
        for invalid in ["", "0", "not-a-generation"] {
            assert!(!context.has_session_generation_authority(&key(invalid)), "{invalid:?}");
        }
        let valid_session = NativeActivityIdentity { id: "42".into(), generation: "1001".into() };
        for corrupt in [
            ActivityKey {
                session: valid_session.clone(),
                request: Some(NativeActivityIdentity { id: String::new(), generation: "x".into() }),
                transaction: None,
            },
            ActivityKey { session: valid_session.clone(), request: None, transaction: Some(String::new()) },
            ActivityKey {
                session: valid_session,
                request: Some(NativeActivityIdentity { id: "1".into(), generation: "2".into() }),
                transaction: Some("tx".into()),
            },
        ] {
            assert!(!corrupt.is_valid());
            assert!(!context.has_session_generation_authority(&corrupt), "{corrupt:?}");
        }
    }

    fn mysql() -> MysqlSessionContext {
        MysqlSessionContext {
            default_database: Some("session-default".into()),
            request_schema: Some("statement-default".into()),
            thread_type: Some("FOREGROUND".into()),
            thread_name: Some("thread/sql/one_connection".into()),
            last_statement_ms: None,
        }
    }

    #[test]
    fn only_a_session_that_runs_nothing_has_a_last_statement_and_its_end_is_never_in_the_future() {
        let count = |ms: u64| Some(Counter::new(ms));
        let native = MysqlSessionContext { request_schema: None, last_statement_ms: count(3_002), ..mysql() };
        assert_eq!(native.last_statement_ended_ms(count(9_000)), count(5_998));
        assert_eq!(native.last_statement_ended_ms(count(3_000)), count(0));
        assert_eq!(native.last_statement_ended_ms(None), None);
        assert_eq!(
            MysqlSessionContext { last_statement_ms: None, ..native.clone() }.last_statement_ended_ms(count(9_000)),
            None
        );

        let session = NativeActivityIdentity { id: "42".into(), generation: "1001".into() };
        let idle = ActivityKey { session, request: None, transaction: None };
        let request = Some(NativeActivityIdentity { id: "3".into(), generation: "4".into() });
        let running = ActivityKey { request, ..idle.clone() };
        assert!(native.is_valid(&idle, true));
        assert!(!native.is_valid(&running, false));
        assert!(MysqlSessionContext { last_statement_ms: None, ..native }.is_valid(&running, false));
    }

    #[test]
    fn native_thread_class_and_type_are_required_for_client_eligibility_independently_of_labels() {
        for (kind, name, command, expected) in [
            (Some("FOREGROUND"), Some("thread/sql/one_connection"), Some("Query"), true),
            (Some("FOREGROUND"), Some("thread/sql/one_connection"), Some("Sleep"), true),
            (Some("BACKGROUND"), Some("thread/sql/one_connection"), Some("Query"), false),
            (Some("FOREGROUND"), Some("thread/sql/slave_sql"), Some("Query"), false),
            (Some("FOREGROUND"), None, Some("Query"), false),
            (None, Some("thread/sql/one_connection"), Some("Query"), false),
            (Some("FOREGROUND"), Some("thread/sql/one_connection"), Some("Binlog Dump"), false),
            (Some("FOREGROUND"), Some("thread/sql/one_connection"), Some("future command"), false),
        ] {
            let mut native = mysql();
            native.thread_type = kind.map(str::to_owned);
            native.thread_name = name.map(str::to_owned);
            assert_eq!(native.is_client_thread(command), expected, "{kind:?}/{name:?}/{command:?}");
        }
    }
}
