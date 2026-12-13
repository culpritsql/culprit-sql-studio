//! Session metadata acquired by an activity reader, with the originating engine's native facts.
use super::{ActivitySession, valid_activity_counter};
use culprit_model::{
    ActivityKey,
    identity::{SessionLifecycle, valid_activity_label},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ActivitySessionContext<Native> {
    pub lifecycle: SessionLifecycle,
    /// Difference of the same-read native sample and login clocks; not current-request duration or a reset epoch.
    pub login_age_ms: Option<String>,
    pub last_request_end_age_ms: Option<String>,
    pub client_library: Option<String>,
    /// Client-reported process identity; never the database server process or an authenticated application identity.
    pub client_process_id: Option<String>,
    pub native: Option<Box<Native>>,
}

/// Engine-specific consistency rules for the facts observed together in one session row.
pub trait NativeSessionDetails: Sized {
    fn is_valid_in(&self, context: &ActivitySessionContext<Self>, key: &ActivityKey, idle: bool) -> bool;
    fn has_established_generation(&self, _key: &ActivityKey) -> bool {
        false
    }
    fn key_has_established_generation(_key: &ActivityKey) -> bool {
        false
    }
}

impl<Native> ActivitySessionContext<Native> {
    /// Client-provided metadata is independent of the measured session clocks and lifecycle.
    pub fn redact_for_sharing(&mut self, redact_native: impl FnOnce(&mut Native)) {
        self.client_library = None;
        self.client_process_id = None;
        if let Some(native) = self.native.as_deref_mut() {
            redact_native(native);
        }
    }

    pub fn map_native<Bound>(self, bind: impl FnOnce(Native) -> Bound) -> ActivitySessionContext<Bound> {
        ActivitySessionContext {
            lifecycle: self.lifecycle,
            login_age_ms: self.login_age_ms,
            last_request_end_age_ms: self.last_request_end_age_ms,
            client_library: self.client_library,
            client_process_id: self.client_process_id,
            native: self.native.map(|value| Box::new(bind(*value))),
        }
    }
}

impl<Native: NativeSessionDetails> ActivitySessionContext<Native> {
    pub fn is_valid_for(&self, key: &ActivityKey, idle: bool) -> bool {
        self.login_age_ms.as_deref().is_none_or(valid_activity_counter)
            && self.last_request_end_age_ms.as_deref().is_none_or(valid_activity_counter)
            && self.client_process_id.as_deref().is_none_or(valid_activity_label)
            && self.client_library.as_deref().is_none_or(|value| value.len() <= 512)
            && self.native.as_deref().is_none_or(|native| native.is_valid_in(self, key, idle))
    }
}

impl<Native: NativeSessionDetails> ActivitySession for ActivitySessionContext<Native> {
    fn is_valid(&self, key: &ActivityKey, idle: bool) -> bool {
        self.is_valid_for(key, idle)
    }

    fn has_session_generation_authority(&self, key: &ActivityKey) -> bool {
        key.is_valid()
            && !matches!(self.lifecycle, SessionLifecycle::PoolResetPrelogin | SessionLifecycle::Connecting)
            && match self.native.as_deref() {
                Some(native) => native.has_established_generation(key),
                None => Native::key_has_established_generation(key),
            }
    }

    fn key_has_session_generation_authority(key: &ActivityKey) -> bool {
        key.is_valid() && Native::key_has_established_generation(key)
    }
}
