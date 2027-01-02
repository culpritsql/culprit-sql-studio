//! Source-qualified session observations and administrative action results.

use crate::{ActivityBlockingStatus, NativeReadContext};
use culprit_model::{
    ActivityKey, ClientName, NativeIdentity, SessionAction,
    plan::{DefinitionPayload, PayloadUnavailable},
    wait_resources::ObservedWaitResource,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct SessionActionTarget {
    pub context: NativeReadContext,
    pub activity: ActivityKey,
    pub statement: Option<NativeIdentity>,
}

impl SessionActionTarget {
    pub fn is_valid_for(&self, action: SessionAction) -> bool {
        self.context.has_qualified_local_owner()
            && matches!(self.context.target, crate::CollectionTarget::Database(_))
            && self.activity.is_valid()
            && self.statement.as_ref().is_none_or(NativeIdentity::is_valid)
            && (action != SessionAction::Cancel || self.activity.request.is_some())
    }

    /// Observation bounds advance on every read; they are provenance, not a new session generation.
    /// A session-level termination remains scoped to that session when its current request advances.
    pub fn matches_action(&self, current: &Self, action: SessionAction) -> bool {
        self.is_valid_for(action)
            && current.is_valid_for(action)
            && self.context.target == current.context.target
            && self.context.partition == current.context.partition
            && self.context.database_writable == current.context.database_writable
            && self.activity.session == current.activity.session
            && (action != SessionAction::Cancel
                || (self.activity.request == current.activity.request && self.statement == current.statement))
    }

    pub fn require_current(&self, current: &Self, action: SessionAction) -> culprit_model::Result<()> {
        if self.matches_action(current, action) { Ok(()) } else { Err(Self::changed()) }
    }

    pub fn changed() -> culprit_model::Error {
        culprit_model::Error::invalid(culprit_model::t!("model.session_action.changed"))
            .with_hint(culprit_model::t!("model.session_action.changed_hint"))
            .with_detail(culprit_model::ErrorDetail::SessionActionChanged)
    }

    pub fn unavailable() -> culprit_model::Error {
        culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("model.session_action.unavailable"),
        )
    }

    pub fn production() -> culprit_model::Error {
        culprit_model::Error::new(
            culprit_model::ErrorCode::PermissionDenied,
            culprit_model::t!("model.session_action.production"),
        )
    }

    pub fn signal_failed() -> culprit_model::Error {
        culprit_model::Error::new(
            culprit_model::ErrorCode::QueryFailed,
            culprit_model::t!("model.session_action.signal_failed"),
        )
    }
}

/// The native server accepted the administrative signal. It has not confirmed cancellation, exit or rollback.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum SessionActionOutcome {
    SignalSent,
}

/// Measurements for this active request, as observed at the instant of the poll.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct SessionResourceUsage {
    pub memory_bytes: u64,
    pub read_bytes: u64,
    pub written_bytes: u64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct Session {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub resource_usage: Option<SessionResourceUsage>,
    /// Presentation eligibility derived from this response's exact Activity row. None means that metadata was
    /// not acquired. This neither authorizes native work nor binds a later progress point to this session.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub progress_eligible: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub sql_context: Option<SessionStatementContext>,
    /// Exact native request/session generations, when the provider retained canonical Activity facts.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub activity_key: Option<ActivityKey>,
    pub id: String,
    /// A source-issued observation for administrative signalling; a displayed ID alone grants no action.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub action_target: Option<SessionActionTarget>,
    pub user: Option<ClientName>,
    pub application: Option<ClientName>,
    pub host: Option<ClientName>,
    pub database: Option<String>,
    pub state: String,
    pub command: Option<String>,
    pub wait: Option<String>,
    pub wait_ms: Option<f64>,
    /// Native targets observed with this wait; absence does not establish a contention-free request.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub wait_resources: Option<Vec<ObservedWaitResource>>,
    pub blocked_by: Option<String>,
    pub elapsed_ms: Option<f64>,
    pub transaction_ms: Option<f64>,
    pub cpu_ms: Option<f64>,
    pub reads: Option<f64>,
    pub sql: Option<String>,
    /// What the request runs when the server names no current statement of it. This text never stands in `sql`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub code: Option<crate::activity::RequestCode>,
    /// Why no SQL can be shown: there is neither `sql` nor the text of a batch in `code`. A procedure needs no reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub sql_unavailable: Option<PayloadUnavailable>,
    /// Typed maintenance classification for an active current statement, derived at ingress before SQL redaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub maintenance: Option<culprit_model::MaintenanceKind>,
    // Established from the engine's native wait category, independently of the displayed wait description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub waiting_on_lock: Option<bool>,
    /// How it is known whom it waits for, if the server didn't say so itself. `Unknown` if it waits for somebody whom this
    /// read doesn't name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub blocking_status: Option<ActivityBlockingStatus>,
}

impl Session {
    /// Stands in `state` if the server doesn't show this login what the session does.
    pub const UNKNOWN_STATE: &str = "unknown";

    /// The SQL of a session, and why it has none. If the server named a batch instead of a statement, the reason
    /// is that of the batch. The procedure around a statement changes nothing about it.
    pub fn sql_or_reason(
        sql: std::result::Result<String, PayloadUnavailable>,
        code: Option<&crate::activity::RequestCode>,
    ) -> (Option<String>, Option<PayloadUnavailable>) {
        let reason = match sql {
            Ok(sql) => return (Some(sql), None),
            Err(reason) => reason,
        };
        let instead = code.filter(|code| code.phase != crate::activity::CodePhase::Running);
        let Some(code) = instead else { return (None, Some(reason)) };
        match code.batch() {
            Some(DefinitionPayload::Unavailable { reason }) => (None, Some(*reason)),
            _ => (None, None),
        }
    }

    pub fn activity_in(&self, profile: &culprit_model::Profile) -> culprit_model::profile::SessionActivity {
        profile.session_activity(&self.state, self.transaction_ms.is_some())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum SessionStatementContext {
    CurrentRequest,
    /// The session runs nothing. This is everything that its client sent last at once.
    PriorSessionBatch,
    /// The session runs nothing. This is its last statement.
    PreviousStatement,
}

impl SessionStatementContext {
    /// For a server that names one statement of each session: the current one, or the last one of an idle session.
    pub fn of_statement(running: bool) -> Self {
        if running { Self::CurrentRequest } else { Self::PreviousStatement }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct SessionActionRoute {
    pub connection: String,
    pub revision: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionActionRequest {
    pub route: SessionActionRoute,
    pub target: SessionActionTarget,
    pub action: SessionAction,
}

impl SessionActionRequest {
    /// Check the claimed target's syntax using only the supplied roster's portable profile.
    pub fn validate_in(&self, roster: &culprit_model::Roster) -> culprit_model::error::Result<()> {
        self.validated_session_with(|id| roster.require(&id).map(|owner| owner.spec())).map(|_| ())
    }

    pub fn validated_session_with(
        &self,
        profile_for_claim: impl FnOnce(
            culprit_model::EngineId,
        ) -> culprit_model::error::Result<&'static culprit_model::Profile>,
    ) -> culprit_model::error::Result<String> {
        if self.route.connection.is_empty()
            || self.route.connection.len() > 64
            || !culprit_model::valid_digest(&self.route.revision)
            || !self.target.is_valid_for(self.action)
        {
            return Err(SessionActionTarget::unavailable());
        }
        let profile = profile_for_claim(self.target.context.target.engine())?;
        let native_session = &self.target.activity.session;
        let session = profile.live_session_id(&native_session.id, &native_session.generation);
        profile.validate_session_id(&session)?;
        Ok(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SourcePartition;
    use culprit_model::{
        EngineId, NativeActivityIdentity,
        identity::{DatabaseIdentity, SharedResourceIdentity, SharedResourceKind},
    };

    const FIXTURE_ENGINE: EngineId = EngineId::from_static("primary");

    fn target() -> SessionActionTarget {
        SessionActionTarget {
            context: NativeReadContext {
                target: DatabaseIdentity::server(FIXTURE_ENGINE, "orders", "fixture.invalid", 5432, None).into(),
                partition: SourcePartition::InstanceLocal {
                    member: Some(SharedResourceIdentity {
                        engine: FIXTURE_ENGINE,
                        kind: SharedResourceKind::Instance,
                        namespace: NativeIdentity::new("native-cluster"),
                        native: NativeIdentity::new("native-member"),
                    }),
                    epoch: Some("native-process-epoch".into()),
                },
                observed_from: "2026-11-15T12:00:00Z".into(),
                observed_until: "2026-11-15T12:00:01Z".into(),
                database_writable: Some(true),
            },
            activity: ActivityKey {
                session: NativeActivityIdentity { id: "42".into(), generation: "backend-start-1".into() },
                request: Some(NativeActivityIdentity { id: "42".into(), generation: "query-start-1".into() }),
                transaction: None,
            },
            statement: Some(NativeIdentity::new("native-statement-1")),
        }
    }

    #[test]
    fn signal_target_round_trips_and_advancing_read_bounds_do_not_replace_a_session() {
        let original = target();
        let recovered: SessionActionTarget = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
        assert_eq!(original, recovered);
        let mut current = original.clone();
        current.context.observed_from = "2026-11-15T12:00:02Z".into();
        current.context.observed_until = "2026-11-15T12:00:03Z".into();
        for action in [SessionAction::Cancel, SessionAction::Terminate] {
            assert!(original.is_valid_for(action));
            assert!(original.matches_action(&current, action));
        }
    }

    #[test]
    fn recycled_sessions_and_changed_native_authority_refuse_both_actions() {
        let original = target();
        for change in 0..6 {
            let mut current = original.clone();
            match change {
                0 => current.activity.session.generation = "replacement-backend".into(),
                1 => current.activity.session.id = "43".into(),
                2 => {
                    current.context.target =
                        DatabaseIdentity::server(FIXTURE_ENGINE, "other", "fixture.invalid", 5432, None).into()
                }
                3 => current.context.database_writable = Some(false),
                4 => {
                    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut current.context.partition
                    else {
                        panic!()
                    };
                    member.native = NativeIdentity::new("replacement-member");
                }
                _ => {
                    let SourcePartition::InstanceLocal { epoch, .. } = &mut current.context.partition else { panic!() };
                    *epoch = Some("restarted-process".into());
                }
            }
            for action in [SessionAction::Cancel, SessionAction::Terminate] {
                assert!(!original.matches_action(&current, action), "change {change}, {action:?}");
                assert_eq!(
                    original.require_current(&current, action).unwrap_err().detail,
                    Some(culprit_model::error::ErrorDetail::SessionActionChanged)
                );
            }
        }
    }

    #[test]
    fn cancel_keeps_the_original_request_while_termination_still_targets_the_same_session() {
        let original = target();
        for change in 0..4 {
            let mut current = original.clone();
            match change {
                0 => current.activity.request.as_mut().unwrap().generation = "next-query".into(),
                1 => current.statement = Some(NativeIdentity::new("next-statement")),
                2 => current.statement = None,
                _ => current.activity.request = None,
            }
            assert!(!original.matches_action(&current, SessionAction::Cancel), "change {change}");
            assert!(original.matches_action(&current, SessionAction::Terminate), "change {change}");
        }
        let mut no_request = original;
        no_request.activity.request = None;
        no_request.activity.transaction = Some("idle-transaction-generation".into());
        assert!(!no_request.is_valid_for(SessionAction::Cancel));
        assert!(no_request.is_valid_for(SessionAction::Terminate));
    }

    #[test]
    fn logical_routes_and_clocks_without_native_ownership_never_authorize_a_signal() {
        let original = target();
        for change in 0..6 {
            let mut unknown = original.clone();
            match change {
                0 => unknown.context.partition = SourcePartition::Target,
                1 => {
                    let SourcePartition::InstanceLocal { member, .. } = &mut unknown.context.partition else {
                        panic!()
                    };
                    *member = None;
                }
                2 => {
                    let SourcePartition::InstanceLocal { epoch, .. } = &mut unknown.context.partition else { panic!() };
                    *epoch = None;
                }
                3 => unknown.activity.session.generation.clear(),
                4 => unknown.context.observed_until = "2026-11-15T11:59:59Z".into(),
                _ => unknown.statement = Some(NativeIdentity::new("")),
            }
            for action in [SessionAction::Cancel, SessionAction::Terminate] {
                assert!(!unknown.is_valid_for(action), "change {change}");
                assert!(!unknown.matches_action(&unknown, action));
            }
        }
    }

    #[test]
    fn unknown_updateability_is_preserved_without_substituting_for_native_actor_identity() {
        let known = target();
        let mut unknown = known.clone();
        unknown.context.database_writable = None;
        for action in [SessionAction::Cancel, SessionAction::Terminate] {
            assert!(unknown.is_valid_for(action));
            assert!(unknown.matches_action(&unknown, action));
            assert!(!known.matches_action(&unknown, action));
            assert!(!unknown.matches_action(&known, action));
        }
        unknown.context.partition = SourcePartition::Target;
        assert!(!unknown.is_valid_for(SessionAction::Terminate));
    }

    #[test]
    fn a_session_says_why_no_sql_can_be_shown_unless_it_runs_a_procedure() {
        use crate::activity::{CodeContent, CodeIdentity, CodePhase, RequestCode};
        let named = |content| RequestCode {
            identity: CodeIdentity::new(NativeIdentity::new("02AB")),
            content,
            phase: CodePhase::Unknown,
        };
        let batch = |text| named(CodeContent::Batch { text });
        let read = batch(DefinitionPayload::from_redacted_text("SELECT 1; SELECT 2".into()));
        let unread = batch(DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized });
        let procedure = named(CodeContent::module(NativeIdentity::new("7"), Some("shop.close_day".into()), None));
        for (code, reason) in [
            (None, Some(PayloadUnavailable::Restricted)),
            (Some(read), None),
            (Some(unread), Some(PayloadUnavailable::Oversized)),
            (
                Some(RequestCode { phase: CodePhase::Running, ..procedure.clone() }),
                Some(PayloadUnavailable::Restricted),
            ),
            (Some(procedure), None),
            (Some(named(CodeContent::Unknown)), None),
        ] {
            let of = |sql| Session::sql_or_reason(sql, code.as_ref());
            assert_eq!(of(Err(PayloadUnavailable::Restricted)), (None, reason), "{code:?}");
            assert_eq!(of(Ok("SELECT 3".into())), (Some("SELECT 3".into()), None));
        }
    }
}
