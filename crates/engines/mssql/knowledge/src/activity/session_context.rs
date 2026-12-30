//! SQL Server session clocks, native state and optional idle connection evidence.
use culprit_model::{
    ActivityKey, Counter,
    derived_diagnosis::DerivedPartKind,
    identity::{SessionLifecycle, valid_activity_label as identifier},
};
use culprit_mssql_portable::Handle;
use culprit_protocol::{
    activity::{ActivitySessionContext, NativeSessionDetails, QueryMemory, RunKey, RunningRequest, TransactionLog},
    derived_diagnosis::responsibility::PartName,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub mod census;

const MAX_NATIVE_DATABASE_NAME_BYTES: usize = 512;
const PLAN_HASH_BYTES: usize = 8;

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
    /// `None` for a session without a current request, and for a read that didn't ask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub request: Option<MssqlRequestExecution>,
    /// The oldest transaction that the session has open where the read looked. A request of a session with several
    /// (MARS) can run in another one, which [`MssqlRequestExecution::transaction_id`] names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub transaction: Option<MssqlSessionTransaction>,
}

/// What SQL Server names a running request by, apart from its text. The next read of the same session can show another
/// statement, and these names tell.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct MssqlRequestExecution {
    /// The transaction that the current statement runs in.
    pub transaction_id: Option<String>,
    /// 0 for a statement of the batch itself, and more for one in a procedure, a trigger or sp_executesql.
    pub nest_level: Option<String>,
    /// Query Store's handle of the current statement. SQL Server names none while Query Store is off and for a
    /// statement that Query Store doesn't record, such as WAITFOR, and SQL Server 2012 never does. So a missing handle
    /// doesn't say that Query Store lacks the statement.
    pub statement_handle: Option<Handle>,
    /// Query Store's ID of the settings that the statement was compiled with.
    pub statement_context: Option<String>,
    pub plan_hash: Option<String>,
    /// How the plan cache finds the plan again. The poll keeps it only for a request that has run for
    /// [`Self::KEEPS_PLAN_HANDLE_AFTER_MS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub plan_handle: Option<Handle>,
    /// The memory that SQL Server has set aside for the sorts and hashes of its queries, and those that wait for some. A
    /// query can use less than it has. `None` if the read didn't bring it.
    pub query_memory: Option<Vec<QueryMemory>>,
}

/// A transaction that a session has open.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct MssqlSessionTransaction {
    pub id: String,
    pub began_without_offset: Option<String>,
    /// Whether the session opened it with BEGIN TRANSACTION or as an implicit transaction. Every other one belongs to one
    /// outermost statement and ends with it. The statement that a poll sees can be another one that this one runs, in a
    /// trigger, a function or INSERT … EXEC.
    pub opened_by_user: Option<bool>,
    /// What it has written to the log of its databases, without that of tempdb.
    pub log_bytes: Option<Counter>,
}
impl MssqlSessionContext {
    fn validate_admission_context(
        &self,
        visitor: &mut culprit_model::engine_owners::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::engine_owners::OwnerWalkResult {
        visitor.check_or_claim_owner(&crate::ID)
    }

    fn associated_database_id(&self) -> Option<&str> {
        self.session_database_id.as_deref().filter(|id| *id != "0")
    }

    fn database_context_is_valid(&self, has_request: bool) -> bool {
        self.session_database_id.as_deref().is_none_or(native_database_id)
            && self.session_database_name.as_deref().is_none_or(|name| {
                !name.is_empty()
                    && name.len() <= MAX_NATIVE_DATABASE_NAME_BYTES
                    && self.associated_database_id().is_some()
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
        culprit_mssql_portable::is_established_login_time(login_without_offset)
            && !matches!(lifecycle, SessionLifecycle::PoolResetPrelogin | SessionLifecycle::Connecting)
    }
}

impl MssqlRequestExecution {
    /// Somebody can ask for the plan of a long request when it's over already. A request that its client gave up on leaves
    /// no row in `sys.dm_exec_query_stats`, so only this handle still finds its plan. Most requests of a poll are shorter,
    /// and nobody asks for theirs later.
    pub const KEEPS_PLAN_HANDLE_AFTER_MS: u32 = 10_000;

    fn is_valid(&self) -> bool {
        [&self.transaction_id, &self.nest_level, &self.statement_context]
            .into_iter()
            .flatten()
            .all(|id| native_count(id))
            && [&self.statement_handle, &self.plan_handle].into_iter().flatten().all(Handle::is_bare)
            && self.plan_hash.as_deref().is_none_or(|hash| native_hex(hash, PLAN_HASH_BYTES))
            && self.query_memory.iter().flatten().all(QueryMemory::is_valid)
    }
}

impl MssqlSessionTransaction {
    fn is_valid(&self) -> bool {
        native_count(&self.id) && self.began_without_offset.as_deref().is_none_or(native_local_time)
    }
}

impl culprit_protocol::activity::SingleEngineSession for MssqlSessionContext {}

impl NativeSessionDetails for MssqlSessionContext {
    fn fits_engine(&self, engine: &culprit_model::EngineId) -> bool {
        engine == &crate::ID
    }

    fn is_valid_in<Host>(&self, context: &ActivitySessionContext<Host>, key: &ActivityKey, idle: bool) -> bool {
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
            && self.request.as_ref().is_none_or(|request| key.request.is_some() && request.is_valid())
            && self.transaction.as_ref().is_none_or(MssqlSessionTransaction::is_valid)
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

    fn has_established_generation(&self, key: &ActivityKey) -> bool {
        self.login_established
            && self.times.login_without_offset == key.session.generation
            && Self::key_has_established_generation(key)
    }

    /// SQL Server gives a statement without a plan, such as WAITFOR, a hash of zeros.
    fn plan_id(&self) -> Option<&str> {
        let hash = self.request.as_ref()?.plan_hash.as_deref()?;
        hash.bytes().any(|digit| digit != b'0').then_some(hash)
    }

    fn query_memory(&self) -> Option<&[QueryMemory]> {
        self.request.as_ref()?.query_memory.as_deref()
    }

    fn transaction_log(&self) -> Option<TransactionLog> {
        let open = self.transaction.as_ref()?;
        let current = self.request.as_ref().and_then(|request| request.transaction_id.as_ref());
        let of_current_statement = open.opened_by_user == Some(false) && current == Some(&open.id);
        Some(TransactionLog { bytes: open.log_bytes?, of_current_statement })
    }

    fn key_has_established_generation(key: &ActivityKey) -> bool {
        key.is_valid() && Self::login_is_established(&key.session.generation, SessionLifecycle::Unknown)
    }

    /// The transaction of the current statement stands in if the session has none open itself.
    fn open_transaction(&self) -> Option<&str> {
        let statement = || self.request.as_ref()?.transaction_id.as_deref().filter(|id| *id != "0");
        self.transaction.as_ref().map(|open| open.id.as_str()).or_else(statement)
    }

    fn last_request(&self) -> Option<(&str, &str)> {
        let MssqlSessionTimeTokens { last_request_start_without_offset, last_request_end_without_offset, .. } =
            &self.times;
        Some((last_request_start_without_offset.as_deref()?, last_request_end_without_offset.as_deref()?))
    }

    fn history_name(&self) -> Option<culprit_model::NativeIdentity> {
        crate::query_store::matching::history_name(self.request.as_ref()?)
    }

    /// The handle that the poll recorded stands for the same batch or procedure as long as its plan is cached.
    fn remembers_ended_work(&self) -> bool {
        true
    }

    fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey> {
        let level = self.request.as_ref().and_then(|running| running.nest_level.as_deref()?.parse().ok());
        level.map(|level| crate::request_work::run_keys(level, request)).unwrap_or_default()
    }

    /// A step of an Agent job says so only in the name that a client gives itself. The report shows that beside the session.
    fn works_for(&self) -> Option<(DerivedPartKind, PartName)> {
        None
    }

    fn hide_for_sharing(&mut self) {
        culprit_model::hide_secrets(&mut self.session_database_name);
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
    (19..=27).contains(&value.len()) && culprit_model::time::valid_local_time(value)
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

fn native_count(value: &str) -> bool {
    value.parse::<i64>().is_ok_and(|native| native >= 0 && native.to_string() == value)
}

fn native_hex(value: &str, most_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= most_bytes * 2
        && value.len().is_multiple_of(2)
        && value.bytes().all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::MssqlActivityPoint;
    use culprit_model::{
        ActivityScopeBasis, NativeActivityIdentity,
        plan::{DefinitionPayload, PayloadUnavailable},
    };
    use culprit_protocol::activity::{
        ActivityBlockingStatus, ActivityCounters, ActivityFrameParticipant, ActivityPoint,
    };

    const ESTABLISHED_LOGIN: &str = "2020-01-01T07:00:00.1533333";
    const PRELOGIN_SENTINEL: &str = "1900-01-01T00:00:00";

    fn point(generation: &str, session: Option<ActivitySessionContext<MssqlSessionContext>>) -> MssqlActivityPoint {
        ActivityPoint {
            blocking_status: ActivityBlockingStatus::Known,
            last_request_age_ms: None,
            transaction_age_ms: None,
            open_transactions: None,
            session_counters: ActivityCounters::default(),
            request_counters: None,
            session_context: session.map(Box::new),
            key: ActivityKey {
                session: NativeActivityIdentity { id: "42".into(), generation: generation.into() },
                request: None,
                transaction: None,
            },
            idle: true,
            scope: ActivityScopeBasis::SessionDatabase,
            state: "sleeping".into(),
            database: Some("shop".into()),
            command: None,
            elapsed_ms: None,
            waiting_on_lock: None,
            wait: None,
            query_hash: None,
            statement_identity: None,
            code: None,
            client: None,
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            previous: None,
            statement_maintenance: None,
        }
    }

    fn native(state: &str, login: &str) -> ActivitySessionContext<MssqlSessionContext> {
        let lifecycle = MssqlSessionContext::lifecycle_from_native_state(state);
        ActivitySessionContext {
            lifecycle,
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: Some(Box::new(MssqlSessionContext {
                native_state: state.into(),
                login_established: MssqlSessionContext::login_is_established(login, lifecycle),
                tds_protocol_version: None,
                elapsed_ms: None,
                session_database_id: None,
                session_database_name: None,
                request_database_id: None,
                times: MssqlSessionTimeTokens {
                    login_without_offset: login.into(),
                    last_request_start_without_offset: None,
                    last_request_end_without_offset: None,
                },
                has_current_request: false,
                request_connection_id: None,
                idle_connection: None,
                request: None,
                transaction: None,
            })),
        }
    }

    #[test]
    fn mssql_session_generation_authority_rejects_prelogin_sentinel_with_or_without_session_context() {
        assert!(point(ESTABLISHED_LOGIN, None).has_session_generation_authority());
        assert!(!point(PRELOGIN_SENTINEL, None).has_session_generation_authority());
        assert!(!point("", None).has_session_generation_authority());

        for lifecycle in [SessionLifecycle::PoolResetPrelogin, SessionLifecycle::Connecting] {
            let ctx = ActivitySessionContext {
                lifecycle,
                login_age_ms: None,
                last_request_end_age_ms: None,
                client_library: None,
                client_process_id: None,
                native: None,
            };
            assert!(!point(ESTABLISHED_LOGIN, Some(ctx)).has_session_generation_authority(), "{lifecycle:?}");
        }

        let unknown = ActivitySessionContext {
            lifecycle: SessionLifecycle::Unknown,
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: None,
        };
        assert!(point(ESTABLISHED_LOGIN, Some(unknown.clone())).has_session_generation_authority());
        assert!(!point(PRELOGIN_SENTINEL, Some(unknown)).has_session_generation_authority());

        assert!(
            point(ESTABLISHED_LOGIN, Some(native("Sleeping", ESTABLISHED_LOGIN))).has_session_generation_authority()
        );
        assert!(
            !point(PRELOGIN_SENTINEL, Some(native("Sleeping", PRELOGIN_SENTINEL))).has_session_generation_authority()
        );
        assert!(
            !point(ESTABLISHED_LOGIN, Some(native("Dormant", ESTABLISHED_LOGIN))).has_session_generation_authority()
        );
        assert!(
            !point(ESTABLISHED_LOGIN, Some(native("Preconnect", ESTABLISHED_LOGIN))).has_session_generation_authority()
        );

        for sentinel in ["1900-01-01 00:00:00", "1900-01-01t00:00:00", "1900-01-01"] {
            assert!(!point(sentinel, None).has_session_generation_authority(), "{sentinel}");
            assert!(!MssqlSessionContext::login_is_established(sentinel, SessionLifecycle::Idle), "{sentinel}");
        }

        let established_ctx = native("Sleeping", ESTABLISHED_LOGIN);
        for bad_key in ["", PRELOGIN_SENTINEL, "1900-01-01 00:00:00", "2020-01-02T07:00:00.1533333"] {
            assert!(
                !point(bad_key, Some(established_ctx.clone())).has_session_generation_authority(),
                "login_established=true must not override invalid or mismatched key {bad_key:?}"
            );
        }
    }

    #[test]
    fn mssql_login_is_established_requires_parseable_native_local_time() {
        for valid in ["2020-01-01T07:00:00", ESTABLISHED_LOGIN] {
            assert!(MssqlSessionContext::login_is_established(valid, SessionLifecycle::Idle), "{valid:?}");
            assert!(point(valid, None).has_session_generation_authority(), "{valid:?}");
        }
        for invalid in [
            "",
            "0",
            "login-1",
            "not-a-generation",
            PRELOGIN_SENTINEL,
            "1900-01-01T00:00:00.0000000",
            "1900-01-01 00:00:00",
            "2020-01-01T07:00:00Z",
            "2020-01-01 07:00:00",
            "2020-01-01T07:00:00.12345678",
        ] {
            assert!(!MssqlSessionContext::login_is_established(invalid, SessionLifecycle::Idle), "{invalid:?}");
            assert!(!point(invalid, None).has_session_generation_authority(), "{invalid:?}");
        }
    }

    /// SQL Server gives a statement without a plan, such as WAITFOR, a hash of zeros.
    #[test]
    fn a_hash_of_zeros_names_no_plan() {
        for (hash, plan) in [
            (Some("FEDCBA9876543210"), Some("FEDCBA9876543210")),
            (Some("0000000000000000"), None),
            (Some(""), None),
            (None, None),
        ] {
            let mut session = native("Running", ESTABLISHED_LOGIN).native.unwrap();
            assert_eq!(session.plan_id(), None, "it runs nothing");
            session.request = Some(MssqlRequestExecution {
                transaction_id: None,
                nest_level: None,
                statement_handle: None,
                statement_context: None,
                plan_hash: hash.map(str::to_owned),
                plan_handle: None,
                query_memory: None,
            });
            assert_eq!(session.plan_id(), plan, "{hash:?}");
        }
    }
}
