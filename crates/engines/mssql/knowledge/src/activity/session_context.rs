//! SQL Server session clocks, native state and optional idle connection evidence.
use culprit_model::{
    ActivityKey,
    identity::{SessionLifecycle, valid_activity_label as identifier},
};
use culprit_protocol::activity::{ActivitySessionContext, NativeSessionDetails};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const MAX_NATIVE_DATABASE_NAME_BYTES: usize = 512;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct MssqlSessionTimeTokens {
    pub login_without_offset: String,
    /// Includes a currently executing request; it is not a binding to one MARS request's statement.
    pub last_request_start_without_offset: Option<String>,
    /// The most recently completed request can differ from both the current request and the latest start.
    pub last_request_end_without_offset: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, validate = Self::validate_admission_context)]
pub struct MssqlSessionContext {
    pub native_state: String,
    /// The native 1900-01-01 prelogin sentinel cannot identify an established session generation.
    pub login_established: bool,
    pub tds_protocol_version: Option<String>,
    /// Signed native sys.dm_exec_sessions.total_elapsed_time, in milliseconds since session establishment.
    /// Negative values remain raw facts but cannot supply a nonnegative age. This is not request work or CPU.
    #[serde(deserialize_with = "Option::deserialize")]
    pub elapsed_ms: Option<String>,
    /// Original sys.dm_exec_sessions database_id, scoped to this native source and point; not a global identity.
    /// A reported zero is retained separately from an unacquired value and supplies no database association.
    pub session_database_id: Option<String>,
    /// Optional DB_NAME(session_database_id) label. NULL/zero never fall back to the reader's database.
    pub session_database_name: Option<String>,
    /// Original request-row database_id, independent of statement text/locators and the session's database.
    pub request_database_id: Option<String>,
    pub times: MssqlSessionTimeTokens,
    pub has_current_request: bool,
    /// Taken only from this exact native request row. No representative connection is selected by session ID.
    pub request_connection_id: Option<String>,
    /// A separately observed primary connection for this idle session, never a current-request identity.
    #[serde(deserialize_with = "Option::deserialize")]
    pub idle_connection: Option<MssqlIdleSessionConnection>,
}
impl MssqlSessionContext {
    fn validate_admission_context(
        &self,
        visitor: &mut culprit_model::engine_owners::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::engine_owners::OwnerWalkResult {
        match visitor.owner() {
            Some(_) => visitor.check_context(|id| *id == crate::ID),
            None => visitor.claim(&crate::ID),
        }
    }

    pub fn is_valid_for<Native>(
        &self,
        context: &ActivitySessionContext<Native>,
        key: &ActivityKey,
        idle: bool,
    ) -> bool {
        let lifecycle = context.lifecycle;
        self.idle_connection.as_ref().is_none_or(|connection| {
            idle && key.request.is_none()
                && !self.has_current_request
                && self.login_established
                && connection.is_valid()
        }) && identifier(&self.native_state)
            && lifecycle == MssqlSessionContext::lifecycle_from_native_state(&self.native_state)
            && self.tds_protocol_version.as_deref().is_none_or(native_integer_code)
            && self.elapsed_ms.as_deref().is_none_or(native_integer_code)
            && self.database_context_is_valid(key.request.is_some())
            && context.client_process_id.as_deref().is_none_or(native_integer_code)
            && self.times.is_valid()
            && self.times.login_without_offset == key.session.generation
            && self.login_established
                == MssqlSessionContext::login_is_established(&self.times.login_without_offset, lifecycle)
            && (self.login_established || context.login_age_ms.is_none())
            && (context.last_request_end_age_ms.is_none() || self.times.last_request_end_without_offset.is_some())
            && (self.login_established || key.request.is_none())
            && idle != self.has_current_request
            && (key.request.is_none() || self.has_current_request)
            && self
                .request_connection_id
                .as_deref()
                .is_none_or(|id| key.request.is_some() && native_connection_token(id))
    }

    fn database_context_is_valid(&self, has_request: bool) -> bool {
        self.session_database_id.as_deref().is_none_or(native_database_id)
            && self.session_database_name.as_deref().is_none_or(|name| {
                !name.is_empty()
                    && name.len() <= MAX_NATIVE_DATABASE_NAME_BYTES
                    && self.session_database_id.as_deref().is_some_and(|id| id != "0")
            })
            && self.request_database_id.as_deref().is_none_or(|id| has_request && native_database_id(id))
    }

    /// Native sys.dm_exec_sessions status only; current request status is a separate observation.
    pub fn lifecycle_from_native_state(native_state: &str) -> SessionLifecycle {
        match native_state.to_ascii_lowercase().as_str() {
            "running" => SessionLifecycle::Running,
            "sleeping" => SessionLifecycle::Idle,
            "dormant" => SessionLifecycle::PoolResetPrelogin,
            "preconnect" => SessionLifecycle::Connecting,
            _ => SessionLifecycle::Unknown,
        }
    }

    /// Native pool-reset/prelogin rows cannot supply an established session generation or current request.
    pub fn login_is_established(login_without_offset: &str, lifecycle: SessionLifecycle) -> bool {
        !login_without_offset.starts_with("1900-01-01T")
            && !matches!(lifecycle, SessionLifecycle::PoolResetPrelogin | SessionLifecycle::Connecting)
    }
}

impl NativeSessionDetails for MssqlSessionContext {
    fn is_valid_in(&self, context: &ActivitySessionContext<Self>, key: &ActivityKey, idle: bool) -> bool {
        self.is_valid_for(context, key, idle)
    }

    fn has_established_generation(&self) -> bool {
        self.login_established
    }
}

impl MssqlSessionTimeTokens {
    pub fn is_valid(&self) -> bool {
        native_local_time(&self.login_without_offset)
            && self.last_request_start_without_offset.as_deref().is_none_or(native_local_time)
            && self.last_request_end_without_offset.as_deref().is_none_or(native_local_time)
    }
}

fn native_local_time(value: &str) -> bool {
    // The native datetime2 projection has at most seven fractional digits. Bounded parsing cannot truncate
    // excess precision or accept an offset that the source never supplied.
    (19..=27).contains(&value.len()) && chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f").is_ok()
}

fn native_connection_token(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) { byte == b'-' } else { byte.is_ascii_hexdigit() }
        })
}

fn native_database_id(value: &str) -> bool {
    value.parse::<i16>().is_ok_and(|native| native >= 0 && native.to_string() == value)
}

fn native_integer_code(value: &str) -> bool {
    value.parse::<i32>().is_ok_and(|native| native.to_string() == value)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum MssqlIdleSessionConnection {
    Observed {
        connection_id: String,
        connected_without_offset: String,
    },
    /// No visible primary connection matched the exact original session association.
    Missing,
    /// The documented native request scope cannot certify absence across the census session population.
    ScopeUnavailable,
    /// At least two primary candidates matched. No representative is retained.
    Ambiguous,
    /// Effective native permission was false or could not be established; no connection population was read.
    VisibilityUnavailable {
        permitted: Option<bool>,
    },
}
impl MssqlIdleSessionConnection {
    fn is_valid(&self) -> bool {
        match self {
            Self::Observed { connection_id, connected_without_offset } => {
                native_connection_token(connection_id)
                    && connection_id.bytes().any(|byte| byte != b'0' && byte != b'-')
                    && native_local_time(connected_without_offset)
            }
            Self::VisibilityUnavailable { permitted } => *permitted != Some(true),
            Self::Missing | Self::Ambiguous | Self::ScopeUnavailable => true,
        }
    }
}
