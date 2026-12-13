//! Both PostgreSQL-family engines offer actions only on an identified client backend.
use crate::activity_point::BackendSample;
use culprit_model::{ActivityScopeBasis, EngineId, Environment, Profile, Result, SessionAction, time::canonical_time};
use culprit_protocol::activity::ActivityPoint;
use culprit_protocol::{CollectionBudget, NativeReadContext, Session, SessionActionTarget};

pub fn action_budget(environment: Environment, max_queries: u32) -> Result<CollectionBudget> {
    if environment.is_production() {
        return Err(SessionActionTarget::production());
    }
    Ok(CollectionBudget {
        max_queries,
        total_timeout_ms: culprit_model::limits::OBSERVE_TIMEOUT.as_millis() as u32,
        ..Default::default()
    })
}

pub fn validate(target: &SessionActionTarget, action: SessionAction, engine: EngineId) -> Result<()> {
    if !target.is_valid_for(action) || target.context.target.engine() != engine {
        return Err(SessionActionTarget::unavailable());
    }
    canonical_time(&target.activity.session.generation).map_err(|_| SessionActionTarget::changed())?;
    if action == SessionAction::Cancel {
        canonical_time(&target.activity.request.as_ref().ok_or_else(SessionActionTarget::changed)?.generation)
            .map_err(|_| SessionActionTarget::changed())?;
    }
    Ok(())
}

pub fn target<Lock>(
    context: &NativeReadContext,
    original: &ActivityPoint<BackendSample, Lock>,
) -> Option<SessionActionTarget> {
    if original.session_context.database_oid.is_none()
        || original.session_context.backend_type.as_deref() != Some("client backend")
        || original.client.as_ref().and_then(|client| client.application.as_deref()) == Some("culprit")
        || original.scope != ActivityScopeBasis::SessionDatabase
    {
        return None;
    }
    let target = SessionActionTarget {
        context: context.clone(),
        activity: original.key.clone(),
        statement: original.statement_identity.clone(),
    };
    target.is_valid_for(SessionAction::Terminate).then_some(target)
}

/// A matching backend identity is insufficient if the reader switched transports during observation.
pub fn confirm(
    expected: &SessionActionTarget,
    current: &SessionActionTarget,
    action: SessionAction,
    opening_generation: Option<u64>,
    current_generation: Option<u64>,
) -> Result<()> {
    if opening_generation != current_generation {
        return Err(SessionActionTarget::changed());
    }
    expected.require_current(current, action)
}

pub fn offered(sessions: &[Session], environment: Environment, profile: &Profile) -> Vec<SessionAction> {
    if environment.is_production() {
        return vec![];
    }
    profile
        .session_actions()
        .into_iter()
        .filter(|action| {
            sessions
                .iter()
                .any(|session| session.action_target.as_ref().is_some_and(|target| target.is_valid_for(*action)))
        })
        .collect()
}
