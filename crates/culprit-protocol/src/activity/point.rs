//! A typed native participant before host-side lock and session evidence are attached.

use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeIdentity,
    identity::valid_activity_label,
    plan::{ActivityClient, DefinitionPayload},
};

use super::{
    ActivityBlockingStatus, ActivityCounters, ActivityFrameParticipant, ActivityLock, ActivityWait, ActivityWaitOwner,
};

/// Native validation for a session in this reader's own engine.
pub trait ActivitySession {
    fn is_valid(&self, key: &ActivityKey, idle: bool) -> bool;
    fn has_session_generation_authority(&self) -> bool;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityPoint<Session, Lock = std::convert::Infallible> {
    pub blocking_status: ActivityBlockingStatus,
    pub last_request_age_ms: Option<String>,
    pub transaction_age_ms: Option<String>,
    pub open_transactions: Option<u32>,
    pub session_counters: ActivityCounters,
    pub request_counters: Option<ActivityCounters>,
    pub session: Session,
    pub key: ActivityKey,
    pub idle: bool,
    pub scope: ActivityScopeBasis,
    pub state: String,
    pub database: Option<String>,
    pub command: Option<String>,
    pub elapsed_ms: Option<String>,
    pub waiting_on_lock: Option<bool>,
    pub wait: Option<ActivityWait<Lock>>,
    pub query_hash: Option<String>,
    pub statement_identity: Option<NativeIdentity>,
    pub client: Option<ActivityClient>,
    pub statement: DefinitionPayload,
}

impl<Session, Lock> ActivityPoint<Session, Lock> {
    pub fn counters(&self) -> &ActivityCounters {
        self.request_counters.as_ref().unwrap_or(&self.session_counters)
    }
}

impl<S: ActivitySession> ActivitySession for Option<Box<S>> {
    fn is_valid(&self, key: &ActivityKey, idle: bool) -> bool {
        self.as_deref().is_none_or(|session| session.is_valid(key, idle))
    }
    fn has_session_generation_authority(&self) -> bool {
        self.as_deref().is_none_or(ActivitySession::has_session_generation_authority)
    }
}

impl<Session: ActivitySession, Lock: ActivityLock> ActivityFrameParticipant for ActivityPoint<Session, Lock> {
    fn blocking_owners(&self) -> &[ActivityWaitOwner] {
        self.wait.as_ref().map_or(&[], |wait| wait.owners.as_slice())
    }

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
            last_request_age_ms: self.last_request_age_ms.as_deref(),
            transaction_age_ms: self.transaction_age_ms.as_deref(),
            session_counters: &self.session_counters,
            request_counters: self.request_counters.as_ref(),
            elapsed_ms: self.elapsed_ms.as_deref(),
            query_hash: self.query_hash.as_deref(),
            statement_identity: self.statement_identity.as_ref(),
            client: self.client.as_ref(),
            statement: &self.statement,
        }
        .is_valid()
            && self.session.is_valid(&self.key, self.idle)
            && self.wait.as_ref().is_none_or(|wait| wait.is_valid_for(&self.key))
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
    pub last_request_age_ms: Option<&'a str>,
    pub transaction_age_ms: Option<&'a str>,
    pub session_counters: &'a ActivityCounters,
    pub request_counters: Option<&'a ActivityCounters>,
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
            && self.last_request_age_ms.is_none_or(valid_activity_counter)
            && self.transaction_age_ms.is_none_or(valid_activity_counter)
            && self.session_counters.is_valid()
            && self.request_counters.is_none_or(ActivityCounters::is_valid)
            && (self.request_counters.is_some() == self.key.request.is_some())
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
