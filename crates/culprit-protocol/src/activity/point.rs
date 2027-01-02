//! One activity row before and after the host binds its session and lock evidence.

use super::selection::ActivityTiming;
use crate::blocking::{ClientWait, Contended, KnownClient};
use culprit_model::redact::public;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, Counter, NativeIdentity, StatementMaintenance,
    derived_diagnosis::DerivedUnseen,
    identity::valid_activity_label,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{
    ActivityBlockingStatus, ActivityCounters, ActivityFrameEntry, ActivityFrameParticipant, ActivityLock, ActivityWait,
    ActivityWaitClass, ActivityWaitOwner, CodeIdentity, CodePhase, CountedWaiters, MAX_QUESTION_TEXT_BYTES,
    PreviousRequest, QueryMemory, RequestCode, RequestWork, RunKey, RunningRequest, TransactionLog, UnnamedWaiters,
    WorkName,
};

/// Only native sessions whose engine is fixed by their type grant unscoped generation authority.
/// A heterogeneous capture must instead supply its selected profile to the frame index.
pub trait SingleEngineSession {}
impl<S: SingleEngineSession> SingleEngineSession for Option<Box<S>> {}
impl<N: SingleEngineSession> SingleEngineSession for super::ActivitySessionContext<N> {}

/// Native validation for a session in this reader's own engine.
pub trait ActivitySession {
    /// Captured session details may be absent from an otherwise valid row.
    fn is_absent(&self) -> bool {
        false
    }

    fn is_valid(&self, key: &ActivityKey, idle: bool) -> bool;
    fn has_session_generation_authority(&self, key: &ActivityKey) -> bool;
    /// Absent session context never grants generation authority by default; engines whose key carries
    /// its own sentinel contract may opt in explicitly.
    fn key_has_session_generation_authority(_key: &ActivityKey) -> bool {
        false
    }
    /// The transaction that this session has open, as the server names it. `None` if the read has no name of it.
    fn open_transaction(&self) -> Option<&str>;
    /// When the last request of the session began and ended.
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
    /// So many sessions wait for a lock, says the server, but this read couldn't find out who. Only the one request that
    /// stands for all of them has it. It can be one of them, and nobody knows whether it is.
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
    /// What the time of the session's request belongs to, so that it can be compared with earlier runs. Empty if the server
    /// names only a part of what the request runs.
    fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey>;
    /// The memory that the queries of the session's request have or wait for. `None` if this read doesn't say it.
    fn query_memory(&self) -> Option<&[QueryMemory]>;
    /// All the memory that the server has set aside for them.
    fn reserved_memory(&self) -> Option<Counter> {
        self.query_memory().map(QueryMemory::of_all)
    }
    /// What the open transaction of the session has written to the log so far, if the server says it.
    fn transaction_log(&self) -> Option<TransactionLog>;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ActivityPoint<Session, Lock> {
    #[serde(default, skip_serializing_if = "ActivitySession::is_absent")]
    #[serde(bound(serialize = "Session: Serialize + ActivitySession"))]
    pub session_context: Session,
    pub blocking_status: ActivityBlockingStatus,
    /// Native current lock-wait verdict, independent of owner visibility or measured wait duration.
    /// None means the source could not establish whether this actor is waiting on a lock.
    pub waiting_on_lock: Option<bool>,
    pub key: ActivityKey,
    pub idle: bool,
    pub scope: ActivityScopeBasis,
    pub state: String,
    pub database: Option<String>,
    pub command: Option<String>,
    /// Age of the previous request start, separate from current request execution time.
    pub last_request_age_ms: Option<Counter>,
    /// None means the metadata source did not measure transaction state.
    pub open_transactions: Option<u32>,
    pub elapsed_ms: Option<Counter>,
    pub transaction_age_ms: Option<Counter>,
    /// These are running totals for different native lifetimes. Never add them or infer a rate from one poll.
    pub session_counters: ActivityCounters,
    pub request_counters: Option<ActivityCounters>,
    pub wait: Option<ActivityWait<Lock>>,
    pub query_hash: Option<String>,
    /// Source-owned current-statement identity, independent of query hash or SQL text. Native qualification and
    /// observation bounds remain necessary before using it for a later, focused read.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement_identity: Option<NativeIdentity>,
    /// What the request ran if the server named no current statement in it, and else the procedure around the statement,
    /// if somebody read its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub code: Option<RequestCode>,
    pub client: Option<ActivityClient>,
    /// The text of the current statement. A whole batch isn't one, and stays with `code`. What an idle session ran last
    /// isn't one either, and stays with `previous`.
    pub statement: DefinitionPayload,
    /// Only for a session that runs nothing. `None` if nobody asked the server for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub previous: Option<PreviousRequest>,
    /// Typed maintenance classification derived once at ingress, from the original statement text before S5 cuts
    /// maintenance statements, or from what the server calls the work if it doesn't show the text. Carries only a closed
    /// enum, never SQL text or relation names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement_maintenance: Option<StatementMaintenance>,
}

impl<Session, Lock> crate::StatementPayload for ActivityPoint<Session, Lock> {
    fn recorded_text(&self) -> (&'static str, &DefinitionPayload) {
        let [statement, batch, previous, previous_batch] = super::ACTIVITY_TEXTS;
        if let Some(text) = self.code.as_ref().and_then(RequestCode::batch) {
            return (batch, text);
        }
        let ended = self.previous.as_ref().and_then(|request| match request {
            PreviousRequest::Statement { text } => Some((previous, text)),
            PreviousRequest::Code { code } => code.batch().map(|text| (previous_batch, text)),
        });
        ended.unwrap_or((statement, &self.statement))
    }
}

impl<Session, Lock> ActivityPoint<Session, Lock> {
    /// The text of what the session runs now: its statement, or the whole batch if the server named no statement.
    pub fn current_text(&self) -> &DefinitionPayload {
        self.code.as_ref().and_then(RequestCode::batch).unwrap_or(&self.statement)
    }

    /// What the server named of the request instead of a statement.
    pub fn code_without_a_statement(&self) -> Option<&CodeIdentity> {
        self.code.as_ref().filter(|_| self.statement_identity.is_none()).map(|code| &code.identity)
    }

    /// The row as a question about it names it.
    pub(super) fn with_a_short_text(mut self) -> Self {
        let previous = self.previous.as_mut().and_then(|request| match request {
            PreviousRequest::Statement { text } => Some(text),
            PreviousRequest::Code { code } => code.batch_mut(),
        });
        let texts = [Some(&mut self.statement), self.code.as_mut().and_then(RequestCode::batch_mut), previous];
        let mut room = MAX_QUESTION_TEXT_BYTES;
        for payload in texts.into_iter().flatten() {
            let DefinitionPayload::Available { text, .. } = payload else { continue };
            // As the file has it, because a line break or a quote takes two characters there.
            let written = serde_json::to_string(text).map_or(usize::MAX, |text| text.len());
            match room.checked_sub(written) {
                Some(left) => room = left,
                None => *payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::KeptInOriginal },
            }
        }
        self
    }

    /// A wait from a blocking reference or another database cannot identify this request.
    pub fn request_wait(&self) -> Option<&ActivityWait<Lock>> {
        self.key.request.as_ref()?;
        if matches!(self.scope, ActivityScopeBasis::OtherDatabase | ActivityScopeBasis::BlockingReference) {
            return None;
        }
        self.wait.as_ref()
    }

    /// Whether it waits for the same as others.
    pub fn waits_for(&self, contended: &Contended) -> bool {
        self.request_wait().is_some_and(|wait| match contended {
            Contended::Resource(resource) => wait.identified_resources.contains(resource),
            Contended::Shortage(class) => wait.class == Some(*class),
            Contended::Client(client) => self.wait_for_client().as_ref() == Some(client),
            Contended::Unnamed(_) => false,
        })
    }

    /// Whom it waits for if its engine says that this wait is one for the client. `None` as well if nobody knows the client.
    pub fn wait_for_client(&self) -> Option<ClientWait> {
        let wait_type = self.request_wait()?.native_type.clone()?;
        let client = KnownClient::of(self.client.as_ref(), self.statement_identity.as_ref())?;
        Some(ClientWait { wait_type, client })
    }

    /// Nobody makes this request wait. Its own statement asked for a pause.
    pub fn is_pausing(&self) -> bool {
        self.request_wait().is_some_and(|wait| wait.class == Some(ActivityWaitClass::OwnPause))
    }

    /// What tells the open transaction of this session from its next one. The server's own name of it stays the same
    /// whether the session runs something or not, and the key of a running request names none.
    pub fn open_transaction(&self) -> Option<&str>
    where
        Session: ActivitySession,
    {
        self.session_context.open_transaction().or(self.key.transaction.as_deref())
    }

    /// How many statements wait for this session, if the server counts them. It can name fewer.
    pub fn counted_waiters(&self) -> Option<CountedWaiters>
    where
        Session: ActivitySession,
    {
        self.session_context.counted_waiters()
    }

    /// See [`ActivitySession::unnamed_waiters`].
    pub fn unnamed_waiters(&self) -> Option<UnnamedWaiters>
    where
        Session: ActivitySession,
    {
        self.session_context.unnamed_waiters()
    }

    /// When a session that runs nothing began and ended its last request.
    pub fn last_request(&self) -> Option<(&str, &str)>
    where
        Session: ActivitySession,
    {
        if self.idle { self.session_context.last_request() } else { None }
    }

    /// Whether the server can still say what this session ran when somebody asks later.
    pub fn can_be_named_later(&self) -> bool
    where
        Session: ActivitySession,
    {
        let is_named = self.work() != RequestWork::Unnamed || self.last_request().is_some();
        is_named && self.session_context.remembers_ended_work()
    }

    /// What tells the work of this row from what the same session did before and after.
    pub fn work_name(&self) -> Option<WorkName>
    where
        Session: ActivitySession,
    {
        WorkName::of(self.work(), self.last_request())
    }

    /// What recognizes another run of this request. Empty for a session that runs nothing.
    pub fn run_keys(&self) -> Vec<RunKey>
    where
        Session: ActivitySession,
    {
        if self.key.request.is_none() {
            return vec![];
        }
        self.session_context.run_keys(RunningRequest {
            work: self.work(),
            query_hash: self.query_hash.as_deref(),
            client: self.client.as_ref(),
        })
    }

    pub fn work(&self) -> RequestWork<'_> {
        RequestWork::new(self.statement_identity.as_ref(), self.code_without_a_statement())
    }

    /// Bind native context and locks without decoding, cloning or reinterpreting a row.
    pub fn map_native<BoundSession, BoundLock>(
        self,
        session: impl FnOnce(Session) -> BoundSession,
        lock: impl FnMut(Lock) -> BoundLock,
    ) -> ActivityPoint<BoundSession, BoundLock> {
        ActivityPoint {
            session_context: session(self.session_context),
            blocking_status: self.blocking_status,
            waiting_on_lock: self.waiting_on_lock,
            key: self.key,
            idle: self.idle,
            scope: self.scope,
            state: self.state,
            database: self.database,
            command: self.command,
            last_request_age_ms: self.last_request_age_ms,
            open_transactions: self.open_transactions,
            elapsed_ms: self.elapsed_ms,
            transaction_age_ms: self.transaction_age_ms,
            session_counters: self.session_counters,
            request_counters: self.request_counters,
            wait: self.wait.map(|wait| wait.map_native(lock)),
            query_hash: self.query_hash,
            statement_identity: self.statement_identity,
            code: self.code,
            client: self.client,
            statement: self.statement,
            previous: self.previous,
            statement_maintenance: self.statement_maintenance,
        }
    }

    pub fn activity_identity(&self) -> ActivityIdentity<'_> {
        ActivityIdentity {
            key: &self.key,
            idle: self.idle,
            state: &self.state,
            database: self.database.as_deref(),
            command: self.command.as_deref(),
            last_request_age_ms: self.last_request_age_ms,
            transaction_age_ms: self.transaction_age_ms,
            session_counters: &self.session_counters,
            request_counters: self.request_counters.as_ref(),
            elapsed_ms: self.elapsed_ms,
            query_hash: self.query_hash.as_deref(),
            statement_identity: self.statement_identity.as_ref(),
            code: self.code.as_ref(),
            client: self.client.as_ref(),
            statement: &self.statement,
            previous: self.previous.as_ref(),
        }
    }

    /// Reject a conflicting label on claimed request-database context. Other scope bases remain unowned context;
    /// accepting them here does not establish membership in the selected database.
    pub fn database_context_is_consistent(&self, database: &str) -> bool {
        self.scope != ActivityScopeBasis::RequestDatabase
            || self.database.as_deref().is_none_or(|observed| observed == database)
    }

    /// Every engine's requests pass here before they're archived. A new field has to say whether it can hold a value.
    pub fn redact_for_grammar(&mut self, grammar: &culprit_model::GrammarProfile) {
        let Self {
            session_context,
            blocking_status,
            waiting_on_lock,
            key,
            idle,
            scope,
            state,
            database,
            command,
            last_request_age_ms,
            open_transactions,
            elapsed_ms,
            transaction_age_ms,
            session_counters,
            request_counters,
            wait,
            query_hash,
            statement_identity,
            code,
            client,
            statement,
            previous,
            statement_maintenance,
        } = self;
        public((session_context, blocking_status, waiting_on_lock, key, idle, scope, state, database, command));
        public((last_request_age_ms, open_transactions, elapsed_ms, transaction_age_ms, session_counters));
        public((request_counters, wait, query_hash, statement_identity, statement_maintenance));
        if let Some(code) = code {
            code.redact_for_grammar(grammar);
        }
        statement.redact_for_grammar(grammar);
        if let Some(previous) = previous {
            previous.redact_for_grammar(grammar);
        }
        if let Some(client) = client {
            client.hide_secrets();
        }
    }
    pub fn timing(&self) -> ActivityTiming {
        ActivityTiming {
            scope: self.scope,
            blocking_status: self.blocking_status,
            idle: self.idle,
            open_transactions: self.open_transactions,
            elapsed_ms: self.elapsed_ms,
            waiting_on_lock: self.waiting_on_lock,
            wait_elapsed_ms: self.wait.as_ref().and_then(|wait| wait.elapsed_ms),
            is_maintenance: self.is_maintenance(),
            known_limit_ms: None,
        }
    }

    /// Only the statement that runs now counts, so a procedure isn't maintenance because of an earlier one.
    pub fn is_maintenance(&self) -> bool {
        self.statement_maintenance.and_then(StatementMaintenance::maintenance_kind).is_some()
    }

    pub fn blocking_uncertain(&self, policy: &crate::collector_fleet::ActivityPolicy) -> bool {
        self.timing().blocking_uncertain(&self.key, policy, false)
    }

    pub fn counters(&self) -> &ActivityCounters {
        self.request_counters.as_ref().unwrap_or(&self.session_counters)
    }
}

/// Session details may be missing on captured rows. Only the selected profile
/// can determine whether a key alone proves a generation in that case.
impl<N: super::NativeSessionDetails, L> ActivityPoint<Option<Box<super::ActivitySessionContext<N>>>, L> {
    pub fn has_session_generation_authority_for_profile(&self, profile: &culprit_model::Profile) -> bool {
        super::ActivitySessionContext::has_authority_for_profile(self.session_context.as_deref(), &self.key, profile)
    }

    /// The same for a row of which only its capture says the engine. An engine that nobody knows proves nothing.
    pub fn has_session_generation_authority_for_engine(&self, engine: &culprit_model::EngineId) -> bool
    where
        N: super::RequestSession,
    {
        N::profile_for_engine(engine).is_some_and(|profile| self.has_session_generation_authority_for_profile(profile))
    }
}

impl<N: super::NativeSessionDetails, L> ActivityPoint<Option<Box<super::ActivitySessionContext<N>>>, L> {
    /// Ordinary export retains native evidence. Only this explicit sharing boundary withdraws private context.
    pub fn hide_context_for_sharing(&mut self) {
        culprit_model::hide_secrets(&mut self.database);
        if let Some(session) = self.session_context.as_deref_mut() {
            if let Some(library) = &mut session.client_library {
                library.hide_secrets();
            }
            if let Some(native) = session.native.as_deref_mut() {
                native.hide_for_sharing();
            }
        }
    }
}

impl<S: ActivitySession> ActivitySession for Option<Box<S>> {
    fn is_absent(&self) -> bool {
        self.is_none()
    }

    fn is_valid(&self, key: &ActivityKey, idle: bool) -> bool {
        self.as_deref().is_none_or(|session| session.is_valid(key, idle))
    }
    fn has_session_generation_authority(&self, key: &ActivityKey) -> bool {
        match self.as_deref() {
            Some(session) => session.has_session_generation_authority(key),
            None => S::key_has_session_generation_authority(key),
        }
    }
    fn open_transaction(&self) -> Option<&str> {
        self.as_deref().and_then(S::open_transaction)
    }
    fn last_request(&self) -> Option<(&str, &str)> {
        self.as_deref().and_then(S::last_request)
    }

    fn transaction_began_with_request(&self) -> bool {
        self.as_deref().is_some_and(S::transaction_began_with_request)
    }

    fn counted_waiters(&self) -> Option<CountedWaiters> {
        self.as_deref().and_then(S::counted_waiters)
    }

    fn unnamed_waiters(&self) -> Option<UnnamedWaiters> {
        self.as_deref().and_then(S::unnamed_waiters)
    }

    fn unseen_owner(&self, owner: &str) -> Option<&DerivedUnseen> {
        self.as_deref().and_then(|session| session.unseen_owner(owner))
    }

    fn history_name(&self) -> Option<NativeIdentity> {
        self.as_deref().and_then(S::history_name)
    }

    fn remembers_ended_work(&self) -> bool {
        self.as_deref().is_some_and(S::remembers_ended_work)
    }

    fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey> {
        self.as_deref().map(|session| session.run_keys(request)).unwrap_or_default()
    }

    fn query_memory(&self) -> Option<&[QueryMemory]> {
        self.as_deref().and_then(S::query_memory)
    }

    fn transaction_log(&self) -> Option<TransactionLog> {
        self.as_deref().and_then(S::transaction_log)
    }
}

impl<Session: ActivitySession, Lock: ActivityLock> ActivityFrameEntry for ActivityPoint<Session, Lock> {
    fn is_kind(&self, kind: super::SessionKind) -> bool {
        kind.includes(self)
    }

    fn blocking_owners(&self) -> &[ActivityWaitOwner] {
        self.wait.as_ref().map_or(&[], |wait| wait.owners.as_slice())
    }

    fn activity_key(&self) -> &ActivityKey {
        &self.key
    }

    fn current_statement_identity(&self) -> Option<&NativeIdentity> {
        self.statement_identity.as_ref()
    }

    fn entry_is_valid(&self) -> bool {
        self.activity_identity().is_valid()
            && self.session_context.is_valid(&self.key, self.idle)
            && self.wait.as_ref().is_none_or(|wait| wait.is_valid_for(&self.key))
    }
}

impl<Session: ActivitySession, Lock: ActivityLock> ActivityPoint<Session, Lock> {
    pub fn is_valid(&self) -> bool {
        self.entry_is_valid()
    }
}

impl<Session: ActivitySession + SingleEngineSession, Lock: ActivityLock> ActivityFrameParticipant
    for ActivityPoint<Session, Lock>
{
    fn has_session_generation_authority(&self) -> bool {
        self.key.is_valid() && self.session_context.has_session_generation_authority(&self.key)
    }
}

/// Common structural validation also applies to an authenticated record reopened from storage.
pub struct ActivityIdentity<'a> {
    pub key: &'a ActivityKey,
    pub idle: bool,
    pub state: &'a str,
    pub database: Option<&'a str>,
    pub command: Option<&'a str>,
    pub last_request_age_ms: Option<Counter>,
    pub transaction_age_ms: Option<Counter>,
    pub session_counters: &'a ActivityCounters,
    pub request_counters: Option<&'a ActivityCounters>,
    pub elapsed_ms: Option<Counter>,
    pub query_hash: Option<&'a str>,
    pub statement_identity: Option<&'a NativeIdentity>,
    pub code: Option<&'a RequestCode>,
    pub client: Option<&'a ActivityClient>,
    pub statement: &'a DefinitionPayload,
    pub previous: Option<&'a PreviousRequest>,
}

impl ActivityIdentity<'_> {
    pub fn is_valid(&self) -> bool {
        self.key.is_valid()
            && (!self.idle || self.key.request.is_none())
            && valid_activity_label(self.state)
            && self.database.is_none_or(|value| !value.is_empty() && value.len() <= 512)
            && self.command.is_none_or(valid_activity_label)
            && self.session_counters.is_valid()
            && self.request_counters.is_none_or(ActivityCounters::is_valid)
            && (self.request_counters.is_some() == self.key.request.is_some())
            && self.query_hash.is_none_or(valid_activity_label)
            && self.statement_identity.is_none_or(|identity| self.key.request.is_some() && identity.is_valid())
            && self.code.is_none_or(|code| {
                let fits = match self.statement_identity {
                    Some(statement) => code.surrounds(statement),
                    None => code.phase != CodePhase::Running && !self.statement.is_available(),
                };
                self.key.request.is_some() && fits && code.is_valid()
            })
            && self.previous.is_none_or(|previous| self.idle && !self.statement.is_available() && previous.is_valid())
            && self.client.is_none_or(ActivityClient::is_valid)
            && self.statement.is_valid()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::{
        ActivitySessionContext, CodeContent, CodeIdentity, CodePhase, CountedSessions, NativeSessionDetails,
        SessionKind,
    };
    use culprit_model::{NativeActivityIdentity, identity::SessionLifecycle};

    #[derive(Clone, Debug, PartialEq)]
    struct StrictSession(bool);

    impl ActivitySession for StrictSession {
        fn is_valid(&self, _: &ActivityKey, _: bool) -> bool {
            true
        }
        fn has_session_generation_authority(&self, _: &ActivityKey) -> bool {
            self.0
        }
        fn open_transaction(&self) -> Option<&str> {
            None
        }
        fn history_name(&self) -> Option<NativeIdentity> {
            None
        }
        fn remembers_ended_work(&self) -> bool {
            self.0
        }

        fn query_memory(&self) -> Option<&[crate::activity::QueryMemory]> {
            None
        }

        fn transaction_log(&self) -> Option<crate::activity::TransactionLog> {
            None
        }
        fn run_keys(&self, _: RunningRequest<'_>) -> Vec<RunKey> {
            vec![RunKey::Statement { hash: "1".into() }]
        }
    }

    struct StrictNative(bool);

    impl NativeSessionDetails for StrictNative {
        fn fits_engine(&self, _: &culprit_model::EngineId) -> bool {
            false
        }
        fn is_valid_in<Host>(&self, _: &ActivitySessionContext<Host>, _: &ActivityKey, _: bool) -> bool {
            true
        }
        fn has_established_generation(&self, key: &ActivityKey) -> bool {
            self.0 && !key.session.generation.is_empty()
        }
        fn open_transaction(&self) -> Option<&str> {
            None
        }
        fn history_name(&self) -> Option<NativeIdentity> {
            None
        }
        fn remembers_ended_work(&self) -> bool {
            false
        }

        fn query_memory(&self) -> Option<&[crate::activity::QueryMemory]> {
            None
        }

        fn transaction_log(&self) -> Option<crate::activity::TransactionLog> {
            None
        }
        fn run_keys(&self, _: RunningRequest<'_>) -> Vec<RunKey> {
            vec![]
        }
        fn plan_id(&self) -> Option<&str> {
            None
        }
        fn works_for(
            &self,
        ) -> Option<(
            culprit_model::derived_diagnosis::DerivedPartKind,
            crate::derived_diagnosis::responsibility::PartName,
        )> {
            None
        }
        fn hide_for_sharing(&mut self) {}
    }

    struct DefaultNative;

    impl NativeSessionDetails for DefaultNative {
        fn fits_engine(&self, _: &culprit_model::EngineId) -> bool {
            false
        }
        fn is_valid_in<Host>(&self, _: &ActivitySessionContext<Host>, _: &ActivityKey, _: bool) -> bool {
            true
        }
        fn open_transaction(&self) -> Option<&str> {
            None
        }
        fn history_name(&self) -> Option<NativeIdentity> {
            None
        }
        fn remembers_ended_work(&self) -> bool {
            false
        }

        fn query_memory(&self) -> Option<&[crate::activity::QueryMemory]> {
            None
        }

        fn transaction_log(&self) -> Option<crate::activity::TransactionLog> {
            None
        }
        fn run_keys(&self, _: RunningRequest<'_>) -> Vec<RunKey> {
            vec![]
        }
        fn plan_id(&self) -> Option<&str> {
            None
        }
        fn works_for(
            &self,
        ) -> Option<(
            culprit_model::derived_diagnosis::DerivedPartKind,
            crate::derived_diagnosis::responsibility::PartName,
        )> {
            None
        }
        fn hide_for_sharing(&mut self) {}
    }

    fn key(generation: &str) -> ActivityKey {
        ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: generation.into() },
            request: None,
            transaction: None,
        }
    }

    type Row = ActivityPoint<Option<Box<StrictSession>>, std::convert::Infallible>;

    fn idle_row() -> Row {
        ActivityPoint {
            session_context: None,
            blocking_status: ActivityBlockingStatus::Known,
            waiting_on_lock: None,
            key: key("2026-01-01T00:00:00"),
            idle: true,
            scope: ActivityScopeBasis::RequestDatabase,
            state: "suspended".into(),
            database: None,
            command: None,
            last_request_age_ms: None,
            open_transactions: None,
            elapsed_ms: None,
            transaction_age_ms: None,
            session_counters: ActivityCounters::default(),
            request_counters: None,
            wait: None,
            query_hash: None,
            statement_identity: None,
            code: None,
            client: None,
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
            previous: None,
            statement_maintenance: None,
        }
    }

    #[test]
    fn a_session_that_a_read_adds_counts_under_every_kind_that_it_is_and_that_the_server_counts() {
        let counted = |of: [Option<u32>; 4]| {
            let [waiting_for_lock, waiting, running, idle_in_transaction] = of;
            CountedSessions { waiting_for_lock, waiting, running, idle_in_transaction }
        };
        let added = |to: [Option<u32>; 4], row: &Row| {
            let mut sessions = counted(to);
            sessions.add(row);
            sessions
        };
        let all = [Some(1); 4];
        let idle = idle_row();
        assert_eq!(added(all, &idle), counted(all), "it has nothing open");
        let holder = Row { open_transactions: Some(1), ..idle_row() };
        assert_eq!(added(all, &holder), counted([Some(1), Some(1), Some(1), Some(2)]));
        let mut running = Row { idle: false, ..idle_row() };
        running.key.request = Some(NativeActivityIdentity { id: "1".into(), generation: "1".into() });
        assert_eq!(added(all, &running), counted([Some(1), Some(1), Some(2), Some(1)]));
        running.wait = Some(ActivityWait {
            class: None,
            identified_resources: vec![],
            native_type: None,
            elapsed_ms: None,
            owners: vec![],
            resources: None,
        });
        assert_eq!(added(all, &running), counted([Some(1), Some(2), Some(2), Some(1)]));
        running.waiting_on_lock = Some(true);
        assert_eq!(added(all, &running), counted([Some(2), Some(2), Some(2), Some(1)]));
        assert_eq!(added([Some(1), None, None, None], &running), counted([Some(2), None, None, None]));
    }

    /// Somebody who asks about it later needs the name of what it did when the trouble was seen.
    #[test]
    fn a_session_is_named_by_the_statement_that_it_runs_or_by_the_code_around_it() {
        use culprit_model::dialect::MaintenanceKind;
        let code = RequestCode {
            identity: CodeIdentity::new(NativeIdentity::new("procedure")),
            content: CodeContent::Unknown,
            phase: CodePhase::Running,
        };
        let row = |statement: bool, code: Option<&RequestCode>, remembers| {
            let mut row = Row { idle: false, code: code.cloned(), ..idle_row() };
            row.session_context = Some(Box::new(StrictSession(remembers)));
            row.statement_identity = statement.then(|| NativeIdentity::new("statement"));
            row.key.request = Some(NativeActivityIdentity { id: "1".into(), generation: "1".into() });
            row
        };
        assert_eq!(row(false, Some(&code), true).code_without_a_statement(), Some(&code.identity));
        assert_eq!(row(true, Some(&code), true).code_without_a_statement(), None);
        assert!(row(true, None, true).can_be_named_later() && !row(true, None, false).can_be_named_later());
        assert!(!row(false, None, true).can_be_named_later(), "nobody knows what it ran");

        let mut running = row(true, None, true);
        assert_eq!(running.run_keys().len(), 1);
        for (class, pauses) in [(ActivityWaitClass::OwnPause, true), (ActivityWaitClass::WorkerQueue, false)] {
            running.wait = Some(ActivityWait {
                class: Some(class),
                identified_resources: vec![],
                native_type: None,
                elapsed_ms: None,
                owners: vec![],
                resources: None,
            });
            assert_eq!(running.is_pausing(), pauses, "{class:?}");
        }
        for (statement, is_maintenance) in [
            (None, false),
            (Some(StatementMaintenance::OtherStatement), false),
            (Some(StatementMaintenance::Maintenance { kind: MaintenanceKind::IndexRebuild }), true),
        ] {
            running.statement_maintenance = statement;
            assert_eq!(running.is_maintenance(), is_maintenance, "{statement:?}");
        }
        running.key.request = None;
        assert!(running.run_keys().is_empty(), "it runs nothing");
    }

    #[test]
    fn requests_wait_for_the_same_if_the_server_names_the_same_thing_or_the_same_kind_of_shortage() {
        use culprit_model::wait_resources::{ObservedWaitResource, WaitResourceKind};
        let page =
            |id: &str| ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new(id) };
        let mut row = Row { idle: false, ..idle_row() };
        row.wait = Some(ActivityWait {
            class: Some(ActivityWaitClass::WorkerQueue),
            identified_resources: vec![page("1:7")],
            native_type: None,
            elapsed_ms: None,
            owners: vec![],
            resources: None,
        });
        let waits = |row: &Row| {
            [
                Contended::Resource(page("1:7")),
                Contended::Shortage(ActivityWaitClass::WorkerQueue),
                Contended::Resource(page("1:8")),
                Contended::Shortage(ActivityWaitClass::ExecutionGrant),
            ]
            .map(|contended| row.waits_for(&contended))
        };
        assert_eq!(waits(&row), [false; 4], "a session without a request waits for nothing");
        row.key.request = Some(NativeActivityIdentity { id: "1".into(), generation: "1".into() });
        assert_eq!(waits(&row), [true, true, false, false]);
        row.scope = ActivityScopeBasis::OtherDatabase;
        assert_eq!(waits(&row), [false; 4], "a request of another database");
    }

    #[test]
    fn requests_of_one_program_wait_for_the_same_client_if_their_wait_is_the_one_for_a_client() {
        let row = |application: &str, host: &str, wait_type: &str| {
            let mut row = Row { idle: false, ..idle_row() };
            row.key.request = Some(NativeActivityIdentity { id: "1".into(), generation: "1".into() });
            row.client = Some(ActivityClient {
                application: Some(application.into()),
                user: Some("shop".into()),
                host: Some(host.into()),
            });
            row.wait = Some(ActivityWait {
                class: None,
                identified_resources: vec![],
                native_type: Some(wait_type.into()),
                elapsed_ms: None,
                owners: vec![],
                resources: None,
            });
            row
        };
        let client = Contended::Client(row("shop-api", "app-1", "SENDS_ROWS").wait_for_client().unwrap());
        assert!(row("shop-api", "app-2", "SENDS_ROWS").waits_for(&client));
        assert!(!row("reports", "app-1", "SENDS_ROWS").waits_for(&client));
        assert!(!row("shop-api", "app-1", "READS_A_PAGE").waits_for(&client), "it waits for something else");
        let idle = Row { wait: None, ..row("shop-api", "app-1", "SENDS_ROWS") };
        assert!(!idle.waits_for(&client));
    }

    #[test]
    fn a_list_has_everybody_of_a_kind_if_it_has_as_many_as_the_server_counted() {
        let mut waiter = Row { idle: false, waiting_on_lock: Some(true), ..idle_row() };
        waiter.key.request = Some(NativeActivityIdentity { id: "1".into(), generation: "1".into() });
        let rows = [waiter, idle_row()];
        let has_all = |waiting_for_lock| {
            let counted = CountedSessions { waiting_for_lock, ..CountedSessions::default() };
            counted.are_all_in(SessionKind::WaitsForLock, rows.iter())
        };
        assert!(has_all(Some(1)) && !has_all(Some(2)));
        assert!(!has_all(None), "nobody counted them");
    }

    #[test]
    fn absent_session_context_does_not_grant_generation_authority_by_default() {
        let key = key("2026-01-01T00:00:00");
        let absent: Option<Box<StrictSession>> = None;
        assert!(!absent.has_session_generation_authority(&key));
        assert!(Some(Box::new(StrictSession(true))).has_session_generation_authority(&key));
        assert!(!Some(Box::new(StrictSession(false))).has_session_generation_authority(&key));
    }

    #[test]
    fn session_context_authority_checks_lifecycle_and_native_details() {
        let key = key("2026-01-01T00:00:00");
        let absent: Option<Box<ActivitySessionContext<StrictNative>>> = None;
        assert!(!absent.has_session_generation_authority(&key));

        let mut context = ActivitySessionContext {
            lifecycle: SessionLifecycle::Running,
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: None,
        };
        assert!(!context.has_session_generation_authority(&key));

        context.native = Some(Box::new(StrictNative(true)));
        assert!(context.has_session_generation_authority(&key));

        context.native = Some(Box::new(StrictNative(false)));
        assert!(!context.has_session_generation_authority(&key));

        context.native = Some(Box::new(StrictNative(true)));
        assert!(!context.has_session_generation_authority(&self::key("")));
        for lifecycle in [SessionLifecycle::PoolResetPrelogin, SessionLifecycle::Connecting] {
            context.lifecycle = lifecycle;
            assert!(!context.has_session_generation_authority(&key), "{lifecycle:?}");
        }

        let default_ctx = ActivitySessionContext {
            lifecycle: SessionLifecycle::Running,
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: Some(Box::new(DefaultNative)),
        };
        assert!(!default_ctx.has_session_generation_authority(&key));
    }

    #[test]
    fn a_question_takes_along_only_as_much_text_as_it_has_room_for() {
        use culprit_model::plan::PayloadUnavailable;
        let text = |sql: String| DefinitionPayload::from_redacted_text(sql);
        let in_original = DefinitionPayload::Unavailable { reason: PayloadUnavailable::KeptInOriginal };
        let half = MAX_QUESTION_TEXT_BYTES / 2;
        let row = |statement: &DefinitionPayload, previous: &DefinitionPayload| {
            let mut row = idle_row();
            row.statement = statement.clone();
            row.previous = Some(PreviousRequest::Statement { text: previous.clone() });
            row
        };
        // Quotes stand around each of them in the file.
        let short = text("x".repeat(half - 2));
        assert_eq!(row(&short, &short).with_a_short_text(), row(&short, &short), "both fit");
        let longer = text("x".repeat(half));
        assert_eq!(row(&short, &longer).with_a_short_text(), row(&short, &in_original), "the first one took its room");
        assert_eq!(row(&text("x".repeat(9 * half)), &longer).with_a_short_text(), row(&in_original, &longer));
        let lines = text("\n".repeat(half));
        assert_eq!(row(&lines, &short).with_a_short_text(), row(&in_original, &short), "a line break takes two");
        let asked = row(&longer, &longer).with_a_short_text();
        assert_eq!(asked.clone().with_a_short_text(), asked, "a question about a question's row is the same one");
    }

    #[test]
    fn a_row_has_a_statement_or_only_its_code_and_one_text() {
        use crate::StatementPayload;
        use culprit_model::plan::PayloadUnavailable;
        let text = |sql: &str| DefinitionPayload::from_redacted_text(sql.into());
        let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        let batch = RequestCode {
            identity: CodeIdentity::new(NativeIdentity::new("batch")),
            content: CodeContent::Batch { text: text("the whole batch") },
            phase: CodePhase::Unknown,
        };
        let of_batch = NativeIdentity::new("statement");
        let counters = ActivityCounters::default();
        let valid = |running: bool,
                     statement_identity: Option<&NativeIdentity>,
                     code: Option<&RequestCode>,
                     statement: &DefinitionPayload| {
            let mut key = key("2026-01-01T00:00:00");
            key.request =
                running.then(|| NativeActivityIdentity { id: "0".into(), generation: "2026-01-01T00:00:01".into() });
            ActivityIdentity {
                key: &key,
                idle: false,
                state: "suspended",
                database: Some("shop"),
                command: Some("SELECT"),
                last_request_age_ms: None,
                transaction_age_ms: None,
                session_counters: &counters,
                request_counters: running.then_some(&counters),
                elapsed_ms: None,
                query_hash: None,
                statement_identity,
                code,
                client: None,
                statement,
                previous: None,
            }
            .is_valid()
        };
        assert!(valid(true, None, Some(&batch), &missing));
        assert!(valid(true, Some(&of_batch), None, &text("one statement")));
        assert!(!valid(false, None, Some(&batch), &missing), "a session that runs nothing");
        assert!(!valid(true, Some(&of_batch), Some(&batch), &missing), "a statement and a batch");
        assert!(!valid(true, None, Some(&batch), &text("the whole batch")), "a batch in the place of a statement");
        let procedure = |handle: &str, phase| RequestCode {
            identity: CodeIdentity::new(NativeIdentity::new(handle)),
            content: CodeContent::module(NativeIdentity::new("7"), Some("shop.close_day".into()), None),
            phase,
        };
        let around = procedure("statement", CodePhase::Running);
        assert!(valid(true, Some(&of_batch), Some(&around), &text("one statement")));
        assert!(valid(true, Some(&of_batch), Some(&around), &missing));
        assert!(!valid(true, None, Some(&around), &missing), "it surrounds a statement that nobody named");
        for other in [procedure("another", CodePhase::Running), procedure("statement", CodePhase::Ended)] {
            assert!(!valid(true, Some(&of_batch), Some(&other), &text("one statement")), "{other:?}");
        }
        let nameless = CodeIdentity::new(NativeIdentity::new(""));
        assert!(!valid(true, None, Some(&RequestCode { identity: nameless, ..batch.clone() }), &missing));

        let mut row = Row { idle: false, code: Some(batch), ..idle_row() };
        assert_eq!(row.recorded_text(), ("code/content/text", &text("the whole batch")));
        assert_eq!(row.current_text(), &text("the whole batch"));
        row.code.as_mut().unwrap().content = CodeContent::Unknown;
        assert_eq!(row.recorded_text(), ("statement", &missing));

        row.code = None;
        row.idle = true;
        let ended = text("UPDATE orders SET total = ?");
        let code = |content| {
            let identity = CodeIdentity::new(NativeIdentity::new("last batch"));
            PreviousRequest::Code { code: RequestCode { identity, content, phase: CodePhase::Unknown } }
        };
        for (previous, recorded) in [
            (PreviousRequest::Statement { text: ended.clone() }, ("previous/text", &ended)),
            (PreviousRequest::Statement { text: missing.clone() }, ("previous/text", &missing)),
            (code(CodeContent::Batch { text: ended.clone() }), ("previous/code/content/text", &ended)),
            (code(CodeContent::module(NativeIdentity::new("7"), None, None)), ("statement", &missing)),
        ] {
            row.previous = Some(previous.clone());
            assert!(row.is_valid(), "{previous:?}");
            assert_eq!(row.recorded_text(), recorded);
            assert_eq!(row.current_text(), &missing, "what ended doesn't run");
        }
        let nameless = CodeIdentity::new(NativeIdentity::new(""));
        let unknown = RequestCode { identity: nameless, content: CodeContent::Unknown, phase: CodePhase::Unknown };
        row.previous = Some(PreviousRequest::Code { code: unknown });
        assert!(!row.is_valid(), "a handle that names nothing");
        row.previous = Some(PreviousRequest::Statement { text: ended.clone() });
        row.statement = ended.clone();
        assert!(!row.is_valid(), "an idle session runs no statement beside its last one");
        row.statement = missing;
        row.idle = false;
        assert!(!row.is_valid(), "only an idle session has a last statement");
    }

    #[test]
    fn what_a_session_ran_last_is_labelled_like_its_kind() {
        use crate::SessionStatementContext::{CurrentRequest, PreviousStatement, PriorSessionBatch};
        let text = DefinitionPayload::from_redacted_text("SELECT ?".into());
        let identity = CodeIdentity::new(NativeIdentity::new("last batch"));
        let code = RequestCode { identity, content: CodeContent::Unknown, phase: CodePhase::Unknown };
        assert_eq!(PreviousRequest::Statement { text }.context(), PreviousStatement);
        let unnamed = PreviousRequest::Code { code: code.clone() };
        assert_eq!((unnamed.context(), unnamed.module()), (PriorSessionBatch, None));
        let content = CodeContent::module(NativeIdentity::new("7"), Some("shop.close_day".into()), None);
        let named = PreviousRequest::Code { code: RequestCode { content, ..code } };
        assert_eq!(named.module(), Some("shop.close_day"));
        assert_eq!(crate::SessionStatementContext::of_statement(true), CurrentRequest);
        assert_eq!(crate::SessionStatementContext::of_statement(false), PreviousStatement);
    }
}
