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
    /// Native details can only establish a generation for the selected owner.
    fn fits_engine(&self, engine: &culprit_model::EngineId) -> bool;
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
    /// An admitted native context must pass its own stricter rule. Only a
    /// missing context may rely on the profile's key-based generation rule.
    pub fn has_authority_for_profile(
        context: Option<&Self>,
        key: &ActivityKey,
        profile: &culprit_model::Profile,
    ) -> bool {
        Self::generation_is_established(
            context,
            key,
            |native| native.fits_engine(profile.id),
            || {
                profile.has_established_session_generation(
                    &key.session.id,
                    &key.session.generation,
                    key.request.as_ref().map(|request| (request.id.as_str(), request.generation.as_str())),
                    key.transaction.as_deref(),
                )
            },
        )
    }

    fn generation_is_established(
        context: Option<&Self>,
        key: &ActivityKey,
        accepts: impl FnOnce(&Native) -> bool,
        without_native: impl FnOnce() -> bool,
    ) -> bool {
        if !key.is_valid()
            || context.is_some_and(|session| {
                matches!(session.lifecycle, SessionLifecycle::PoolResetPrelogin | SessionLifecycle::Connecting)
            })
        {
            return false;
        }
        match context.and_then(|session| session.native.as_deref()) {
            Some(native) => accepts(native) && native.has_established_generation(key),
            None => without_native(),
        }
    }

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
        Self::generation_is_established(Some(self), key, |_| true, || Native::key_has_established_generation(key))
    }

    fn key_has_session_generation_authority(key: &ActivityKey) -> bool {
        key.is_valid() && Native::key_has_established_generation(key)
    }
}
