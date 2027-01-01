//! Session metadata acquired by an activity reader, with the originating engine's native facts.
use super::{ActivitySession, CountedWaiters, QueryMemory, RunKey, RunningRequest, UnnamedWaiters};
use crate::derived_diagnosis::responsibility::PartName;
use culprit_model::{
    ActivityKey, ClientName, Counter, NativeIdentity,
    derived_diagnosis::{DerivedPartKind, DerivedUnseen},
    identity::{SessionLifecycle, valid_activity_label},
};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ActivitySessionContext<Native> {
    pub lifecycle: SessionLifecycle,
    /// Difference of the same-read native sample and login clocks; not current-request duration or a reset epoch.
    pub login_age_ms: Option<Counter>,
    pub last_request_end_age_ms: Option<Counter>,
    pub client_library: Option<ClientName>,
    /// Client-reported process identity; never the database server process or an authenticated application identity.
    pub client_process_id: Option<String>,
    pub native: Option<Box<Native>>,
}

/// What an engine says of its own part of a session row. The host's union of all engines' parts passes each question on.
pub trait NativeSessionDetails: Sized + 'static {
    /// Native details can only establish a generation for the selected owner.
    fn fits_engine(&self, engine: &culprit_model::EngineId) -> bool;
    /// Whether the facts observed together in one row agree. The context may hold this part inside the host's union.
    fn is_valid_in<Host>(&self, context: &ActivitySessionContext<Host>, key: &ActivityKey, idle: bool) -> bool;
    fn has_established_generation(&self, _key: &ActivityKey) -> bool {
        false
    }
    fn key_has_established_generation(_key: &ActivityKey) -> bool {
        false
    }
    /// The transaction that this session has open, as the server names it. `None` if the read has no name of it.
    fn open_transaction(&self) -> Option<&str>;
    /// When the last request of the session began and ended, as the server says it. A session that runs nothing did
    /// nothing else since if both are still the same.
    fn last_request(&self) -> Option<(&str, &str)> {
        None
    }
    /// Whether nothing else ran in the open transaction before the request that the session runs or ran last, by the server's
    /// own times. An engine says so only if its server keeps both of them exactly.
    fn transaction_began_with_request(&self) -> bool {
        false
    }
    /// How many statements wait for this session. `None` if the server didn't count them.
    fn counted_waiters(&self) -> Option<CountedWaiters> {
        None
    }
    /// How many wait for a lock whom this read can't name. See [`ActivitySession::unnamed_waiters`].
    fn unnamed_waiters(&self) -> Option<UnnamedWaiters> {
        None
    }
    /// Why this read has no row of the session or the transaction that the request waits for, by its native ID. `None` if
    /// the server didn't say.
    fn unseen_owner(&self, _owner: &str) -> Option<&DerivedUnseen> {
        None
    }
    /// What the server's query history calls the current statement, if the server said so while it ran.
    fn history_name(&self) -> Option<NativeIdentity>;
    /// Whether the server can still say what a statement was after the request that ran it is over.
    fn remembers_ended_work(&self) -> bool;
    /// What the server calls the plan that the session's request runs. None if it doesn't say.
    fn plan_id(&self) -> Option<&str>;
    /// What the time of the session's request belongs to, so that it can be compared with earlier runs. Empty if the server
    /// names only a part of what the request runs.
    fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey>;
    /// The memory that the queries of the session's request have or wait for. `None` if this read doesn't say it.
    fn query_memory(&self) -> Option<&[QueryMemory]>;
    /// What the open transaction has written to the log so far, if the server says it.
    fn transaction_log(&self) -> Option<TransactionLog>;
    /// The job or the maintenance that the server started this session for. `None` if the server doesn't say so. The name
    /// that a client gives itself is no proof.
    fn works_for(&self) -> Option<(DerivedPartKind, PartName)>;
    /// Hide what a shared copy may not show. An ordinary export keeps it.
    fn hide_for_sharing(&mut self);
}

/// For an engine that says nothing of its own about a session.
impl NativeSessionDetails for Infallible {
    fn fits_engine(&self, _: &culprit_model::EngineId) -> bool {
        match *self {}
    }

    fn is_valid_in<Host>(&self, _: &ActivitySessionContext<Host>, _: &ActivityKey, _: bool) -> bool {
        match *self {}
    }

    fn open_transaction(&self) -> Option<&str> {
        match *self {}
    }

    fn history_name(&self) -> Option<NativeIdentity> {
        match *self {}
    }

    fn remembers_ended_work(&self) -> bool {
        match *self {}
    }

    fn plan_id(&self) -> Option<&str> {
        match *self {}
    }

    fn run_keys(&self, _: RunningRequest<'_>) -> Vec<RunKey> {
        match *self {}
    }

    fn query_memory(&self) -> Option<&[QueryMemory]> {
        match *self {}
    }

    fn transaction_log(&self) -> Option<TransactionLog> {
        match *self {}
    }

    fn works_for(&self) -> Option<(DerivedPartKind, PartName)> {
        match *self {}
    }

    fn hide_for_sharing(&mut self) {
        match *self {}
    }
}

/// A reader's own session, before the host adds what all engines record alike. The rest of the row says what it does.
pub trait BareSession: NativeSessionDetails {
    fn lifecycle_of(key: &ActivityKey, idle: bool) -> SessionLifecycle;
}

impl<S: BareSession> ActivitySession for S {
    fn is_valid(&self, key: &ActivityKey, idle: bool) -> bool {
        let context = ActivitySessionContext::<Infallible>::without_details(S::lifecycle_of(key, idle));
        self.is_valid_in(&context, key, idle)
    }

    fn has_session_generation_authority(&self, key: &ActivityKey) -> bool {
        self.has_established_generation(key)
    }

    fn key_has_session_generation_authority(key: &ActivityKey) -> bool {
        S::key_has_established_generation(key)
    }

    fn open_transaction(&self) -> Option<&str> {
        NativeSessionDetails::open_transaction(self)
    }

    fn last_request(&self) -> Option<(&str, &str)> {
        NativeSessionDetails::last_request(self)
    }

    fn transaction_began_with_request(&self) -> bool {
        NativeSessionDetails::transaction_began_with_request(self)
    }

    fn counted_waiters(&self) -> Option<CountedWaiters> {
        NativeSessionDetails::counted_waiters(self)
    }

    fn unnamed_waiters(&self) -> Option<UnnamedWaiters> {
        NativeSessionDetails::unnamed_waiters(self)
    }

    fn unseen_owner(&self, owner: &str) -> Option<&DerivedUnseen> {
        NativeSessionDetails::unseen_owner(self, owner)
    }

    fn history_name(&self) -> Option<NativeIdentity> {
        NativeSessionDetails::history_name(self)
    }

    fn remembers_ended_work(&self) -> bool {
        NativeSessionDetails::remembers_ended_work(self)
    }

    fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey> {
        NativeSessionDetails::run_keys(self, request)
    }

    fn query_memory(&self) -> Option<&[QueryMemory]> {
        NativeSessionDetails::query_memory(self)
    }

    fn transaction_log(&self) -> Option<TransactionLog> {
        NativeSessionDetails::transaction_log(self)
    }
}

/// What one transaction has written to the log of its database.
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactionLog {
    pub bytes: Counter,
    /// The server opened the transaction for the statement that the session runs now, so nothing else has written in it.
    pub of_current_statement: bool,
}

impl<Native> ActivitySessionContext<Native> {
    /// A session of which only its state is known.
    pub fn without_details(lifecycle: SessionLifecycle) -> Self {
        Self {
            lifecycle,
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: None,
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
        self.client_process_id.as_deref().is_none_or(valid_activity_label)
            && self.client_library.as_ref().is_none_or(ClientName::fits)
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

    fn open_transaction(&self) -> Option<&str> {
        self.native.as_deref().and_then(Native::open_transaction)
    }

    fn last_request(&self) -> Option<(&str, &str)> {
        self.native.as_deref().and_then(Native::last_request)
    }

    fn transaction_began_with_request(&self) -> bool {
        self.native.as_deref().is_some_and(Native::transaction_began_with_request)
    }

    fn counted_waiters(&self) -> Option<CountedWaiters> {
        self.native.as_deref().and_then(Native::counted_waiters)
    }

    fn unnamed_waiters(&self) -> Option<UnnamedWaiters> {
        self.native.as_deref().and_then(Native::unnamed_waiters)
    }

    fn unseen_owner(&self, owner: &str) -> Option<&DerivedUnseen> {
        self.native.as_deref().and_then(|native| native.unseen_owner(owner))
    }

    fn history_name(&self) -> Option<NativeIdentity> {
        self.native.as_deref().and_then(Native::history_name)
    }

    fn remembers_ended_work(&self) -> bool {
        self.native.as_deref().is_some_and(Native::remembers_ended_work)
    }

    fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey> {
        self.native.as_deref().map(|native| native.run_keys(request)).unwrap_or_default()
    }

    fn query_memory(&self) -> Option<&[QueryMemory]> {
        self.native.as_deref().and_then(Native::query_memory)
    }

    fn transaction_log(&self) -> Option<TransactionLog> {
        self.native.as_deref().and_then(Native::transaction_log)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::NativeActivityIdentity;
    use serde_json::{from_value, json};

    /// Both come from the client, so a stored session can hold any text there.
    #[test]
    fn a_session_is_valid_only_if_both_names_that_its_client_gave_fit() {
        let key = ActivityKey {
            session: NativeActivityIdentity { id: "7".into(), generation: "1".into() },
            request: None,
            transaction: None,
        };
        let long = "x".repeat(ClientName::MOST_BYTES + 1);
        for (process, library, is_valid) in
            [("412", "libmysql", true), ("412", &*long, false), ("", "libmysql", false), ("", &*long, false)]
        {
            let session = ActivitySessionContext::<Infallible> {
                client_process_id: Some(process.into()),
                client_library: Some(from_value(json!(library)).unwrap()),
                ..ActivitySessionContext::without_details(SessionLifecycle::Idle)
            };
            assert_eq!(session.is_valid_for(&key, true), is_valid, "{process:?}, {} bytes", library.len());
        }
    }
}
