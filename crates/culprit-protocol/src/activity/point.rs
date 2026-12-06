//! A typed native participant before host-side lock and session evidence are attached.

use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeIdentity,
    identity::valid_activity_label,
    plan::{ActivityClient, DefinitionPayload},
};

use super::ActivityFrameParticipant;

/// Native validation for a session in this reader's own engine.
pub trait ActivitySession {
    fn is_valid(&self, key: &ActivityKey, idle: bool) -> bool;
    fn has_session_generation_authority(&self) -> bool;
}

#[derive(Clone)]
pub struct ActivityPoint<Session> {
    pub session: Session,
    pub key: ActivityKey,
    pub idle: bool,
    pub scope: ActivityScopeBasis,
    pub state: String,
    pub database: Option<String>,
    pub command: Option<String>,
    pub elapsed_ms: Option<String>,
    pub waiting_on_lock: Option<bool>,
    pub wait: Option<ActivityWaitPoint>,
    pub query_hash: Option<String>,
    pub statement_identity: Option<NativeIdentity>,
    pub client: Option<ActivityClient>,
    pub statement: DefinitionPayload,
}

/// The native wait the participant itself reported, before any references to other sessions are attached.
#[derive(Clone)]
pub struct ActivityWaitPoint {
    pub native_type: String,
    pub elapsed_ms: Option<String>,
}

impl<Session: ActivitySession> ActivityFrameParticipant for ActivityPoint<Session> {
    fn activity_key(&self) -> &ActivityKey {
        &self.key
    }

    fn current_statement_identity(&self) -> Option<&NativeIdentity> {
        self.statement_identity.as_ref()
    }

    fn is_valid(&self) -> bool {
        ActivityIdentity {
            key: &self.key,
            idle: self.idle,
            state: &self.state,
            database: self.database.as_deref(),
            command: self.command.as_deref(),
            elapsed_ms: self.elapsed_ms.as_deref(),
            query_hash: self.query_hash.as_deref(),
            statement_identity: self.statement_identity.as_ref(),
            client: self.client.as_ref(),
            statement: &self.statement,
        }
        .is_valid()
            && self.session.is_valid(&self.key, self.idle)
            && self.wait.as_ref().is_none_or(|wait| {
                valid_activity_label(&wait.native_type) && wait.elapsed_ms.as_deref().is_none_or(valid_activity_counter)
            })
    }

    fn has_session_generation_authority(&self) -> bool {
        self.session.has_session_generation_authority()
    }
}

/// Common structural validation also applies to an authenticated record reopened from storage.
pub struct ActivityIdentity<'a> {
    pub key: &'a ActivityKey,
    pub idle: bool,
    pub state: &'a str,
    pub database: Option<&'a str>,
    pub command: Option<&'a str>,
    pub elapsed_ms: Option<&'a str>,
    pub query_hash: Option<&'a str>,
    pub statement_identity: Option<&'a NativeIdentity>,
    pub client: Option<&'a ActivityClient>,
    pub statement: &'a DefinitionPayload,
}

impl ActivityIdentity<'_> {
    pub fn is_valid(&self) -> bool {
        self.key.is_valid()
            && (!self.idle || self.key.request.is_none())
            && valid_activity_label(self.state)
            && self.database.is_none_or(|value| !value.is_empty() && value.len() <= 512)
            && self.command.is_none_or(valid_activity_label)
            && self.elapsed_ms.is_none_or(valid_activity_counter)
            && self.query_hash.is_none_or(valid_activity_label)
            && self.statement_identity.is_none_or(|identity| self.key.request.is_some() && identity.is_valid())
            && self.client.is_none_or(ActivityClient::is_valid)
            && self.statement.is_valid()
    }
}

pub fn valid_activity_counter(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 20
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok()
}
