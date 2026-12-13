//! Source-qualified session observations and administrative action results.

use crate::NativeReadContext;
use culprit_model::{ActivityKey, NativeIdentity, SessionAction, wait_resources::ObservedWaitResource};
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
    pub user: Option<String>,
    pub application: Option<String>,
    pub host: Option<String>,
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
    /// Typed maintenance classification for an active current statement, derived at ingress before SQL redaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub maintenance: Option<culprit_model::MaintenanceKind>,
    // Established from the engine's native wait category, independently of the displayed wait description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub waiting_on_lock: Option<bool>,
}

impl Session {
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
    PriorSessionBatch,
}
