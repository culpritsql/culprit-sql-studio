//! Administrative signals retain their observed source and native generations. Native PID/SPID signalling is
//! still a precheck followed by a signal, not an atomic compare-and-signal operation or proof of completion.
use super::{Deserialize, LiveState, Serialize, TS};
use culprit_model::{EngineId, SessionAction};
use culprit_protocol::SessionActionTarget;
#[cfg(test)]
use {
    culprit_model::{ActivityKey, identity::NativeIdentity},
    culprit_protocol::NativeReadContext,
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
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
    /// Check the claimed target's syntax using only the supplied roster's portable profile.
    pub fn validate_in(&self, roster: &culprit_model::Roster) -> culprit_model::error::Result<()> {
        self.validated_session_with(|id| roster.require(&id).map(|owner| owner.spec())).map(|_| ())
    }

    fn validated_session_with(
        &self,
        profile_for_claim: impl FnOnce(EngineId) -> culprit_model::error::Result<&'static culprit_model::Profile>,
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

impl LiveState {
    pub fn action_request_in(
        &self,
        session: &str,
        action: SessionAction,
        roster: &culprit_model::Roster,
    ) -> culprit_model::error::Result<SessionActionRequest> {
        self.action_request_with(session, action, |id| roster.require(&id).map(|owner| owner.spec()))
    }

    fn action_request_with(
        &self,
        session: &str,
        action: SessionAction,
        profile_for_claim: impl FnOnce(EngineId) -> culprit_model::error::Result<&'static culprit_model::Profile>,
    ) -> culprit_model::error::Result<SessionActionRequest> {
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

#[cfg(test)]
mod tests;

#[cfg(test)]
#[test]
fn scoped_session_action_checks_structure_before_the_claimed_engine_syntax() {
    let roster = culprit_portable_roster::builtin_roster();
    use culprit_model::{
        NativeActivityIdentity,
        identity::{SharedResourceIdentity, SharedResourceKind},
    };
    use culprit_protocol::SourcePartition;

    let engine = culprit_portable_roster::engine_ids::POSTGRES;
    let admitted = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
    let excluded = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let mut request = SessionActionRequest {
        route: SessionActionRoute { connection: "staging".into(), revision: culprit_model::plan::digest(b"route") },
        target: SessionActionTarget {
            context: NativeReadContext {
                target: culprit_model::identity::DatabaseIdentity::server(
                    engine.clone(),
                    "orders",
                    "fixture.invalid",
                    5432,
                    None,
                )
                .into(),
                partition: SourcePartition::InstanceLocal {
                    member: Some(SharedResourceIdentity {
                        engine: engine.clone(),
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
    let encode = |error: culprit_model::error::Error| serde_json::to_value(error).unwrap();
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
