//! Administrative signals retain their observed source and native generations. Native PID/SPID signalling is
//! still a precheck followed by a signal, not an atomic compare-and-signal operation or proof of completion.
use super::*;
use crate::telemetry::{ActivityKey, NativeIdentity, NativeReadContext};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct SessionActionTarget {
    pub context: NativeReadContext,
    pub activity: ActivityKey,
    pub statement: Option<NativeIdentity>,
}

impl SessionActionTarget {
    pub fn is_valid_for(&self, action: SessionAction) -> bool {
        self.context.has_qualified_local_owner()
            && matches!(self.context.target, crate::telemetry::CollectionTarget::Database(_))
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

    pub fn require_current(&self, current: &Self, action: SessionAction) -> crate::Result<()> {
        if self.matches_action(current, action) { Ok(()) } else { Err(Self::changed()) }
    }

    pub fn changed() -> crate::Error {
        crate::Error::invalid(crate::t!("model.session_action.changed"))
            .with_hint(crate::t!("model.session_action.changed_hint"))
            .with_detail(crate::ErrorDetail::SessionActionChanged)
    }

    pub fn unavailable() -> crate::Error {
        crate::Error::new(crate::ErrorCode::Unsupported, crate::t!("model.session_action.unavailable"))
    }

    pub fn production() -> crate::Error {
        crate::Error::new(crate::ErrorCode::PermissionDenied, crate::t!("model.session_action.production"))
    }

    pub fn signal_failed() -> crate::Error {
        crate::Error::new(crate::ErrorCode::QueryFailed, crate::t!("model.session_action.signal_failed"))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct SessionActionRoute {
    pub connection: String,
    pub revision: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct SessionActionRequest {
    pub route: SessionActionRoute,
    pub target: SessionActionTarget,
    pub action: SessionAction,
}

impl SessionActionRequest {
    pub fn validate(&self) -> crate::Result<()> {
        self.validated_session_with(|id| Ok(id.spec())).map(|_| ())
    }

    /// Check the claimed target's syntax using only the supplied roster's portable profile.
    pub fn validate_in(&self, roster: &crate::Roster) -> crate::Result<()> {
        self.validated_session_with(|id| roster.require(&id).map(crate::ResolvedEngine::spec)).map(|_| ())
    }

    fn validated_session_with(
        &self,
        profile_for_claim: impl FnOnce(Engine) -> crate::Result<&'static crate::Profile>,
    ) -> crate::Result<String> {
        if self.route.connection.is_empty()
            || self.route.connection.len() > 64
            || !crate::telemetry::valid_digest(&self.route.revision)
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

impl LiveState {
    /// Preserve one exact observation for a later signal. Ambiguous IDs cannot select an arbitrary row.
    pub fn action_request(&self, session: &str, action: SessionAction) -> crate::Result<SessionActionRequest> {
        self.action_request_with(session, action, |id| Ok(id.spec()))
    }

    pub fn action_request_in(
        &self,
        session: &str,
        action: SessionAction,
        roster: &crate::Roster,
    ) -> crate::Result<SessionActionRequest> {
        self.action_request_with(session, action, |id| roster.require(&id).map(crate::ResolvedEngine::spec))
    }

    fn action_request_with(
        &self,
        session: &str,
        action: SessionAction,
        profile_for_claim: impl FnOnce(Engine) -> crate::Result<&'static crate::Profile>,
    ) -> crate::Result<SessionActionRequest> {
        if !self.session_actions.contains(&action) {
            return Err(SessionActionTarget::unavailable());
        }
        let mut rows = self.sessions.iter().filter(|row| row.id == session);
        let row = rows.next().ok_or_else(SessionActionTarget::changed)?;
        if rows.next().is_some() {
            return Err(SessionActionTarget::changed());
        }
        let request = SessionActionRequest {
            route: self.session_action_route.clone().ok_or_else(SessionActionTarget::unavailable)?,
            target: row.action_target.clone().ok_or_else(SessionActionTarget::unavailable)?,
            action,
        };
        if request.validated_session_with(profile_for_claim)? != row.id {
            return Err(SessionActionTarget::changed());
        }
        Ok(request)
    }
}

/// The native server accepted the administrative signal. It has not confirmed cancellation, exit or rollback.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum SessionActionOutcome {
    SignalSent,
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[test]
fn scoped_session_action_checks_structure_before_the_claimed_engine_syntax() {
    let roster = crate::builtin_roster();
    use crate::telemetry::{NativeActivityIdentity, SharedResourceIdentity, SharedResourceKind, SourcePartition};

    let engine = Engine::Postgres;
    let admitted = crate::Roster::new([engine]).unwrap();
    let excluded = crate::Roster::new([Engine::Sqlite]).unwrap();
    let mut request = SessionActionRequest {
        route: SessionActionRoute { connection: "staging".into(), revision: crate::telemetry::digest(b"route") },
        target: SessionActionTarget {
            context: NativeReadContext {
                target: crate::DatabaseIdentity::server(engine, "orders", "fixture.invalid", 5432, None).into(),
                partition: SourcePartition::InstanceLocal {
                    member: Some(SharedResourceIdentity {
                        engine,
                        kind: SharedResourceKind::Instance,
                        namespace: NativeIdentity::new("cluster"),
                        native: NativeIdentity::new("member"),
                    }),
                    epoch: Some("epoch".into()),
                },
                observed_from: "2026-11-15T12:00:00Z".into(),
                observed_until: "2026-11-15T12:00:01Z".into(),
                database_writable: Some(true),
            },
            activity: ActivityKey {
                session: NativeActivityIdentity { id: "42".into(), generation: "backend-start".into() },
                request: None,
                transaction: None,
            },
            statement: None,
        },
        action: SessionAction::Terminate,
    };
    request.validate_in(&roster).unwrap();
    request.validate_in(&admitted).unwrap();
    let encode = |error: crate::Error| serde_json::to_value(error).unwrap();
    let absent = encode(excluded.require(&engine).unwrap_err());
    request.target.activity.session.id = "invalid-pid".into();
    let invalid_syntax = serde_json::json!({
        "code": "invalid_input", "message": "'invalid-pid' is not a session id", "hint": null,
    });
    assert_eq!(encode(request.validate_in(&roster).unwrap_err()), invalid_syntax);
    assert_eq!(encode(request.validate_in(&admitted).unwrap_err()), invalid_syntax);
    assert_eq!(encode(request.validate_in(&excluded).unwrap_err()), absent);
    request.route.connection.clear();
    assert_eq!(encode(request.validate_in(&excluded).unwrap_err()), encode(SessionActionTarget::unavailable()),);
}
