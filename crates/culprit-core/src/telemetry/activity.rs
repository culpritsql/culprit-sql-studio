//! Provider-neutral activity facts and bounded selection of persistent issues and their blocker context.
use culprit_protocol::activity::{BlockingContextSelection, selection::ActivityTiming};
use culprit_protocol::{ActivityBlockingStatus, ActivityCondition, ActivityWaitOwner, BlockingObservation};

use super::{ActivityFrameEvidence, CollectionDescription, Deserialize, Result, Serialize, TS};
use culprit_model::{
    identity::NativeIdentity,
    plan::{ActivityClient, DefinitionPayload},
};
use culprit_protocol::activity::ActivityCounters;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
mod context;
mod session_context;
pub use session_context::{ActivitySessionContext, PostgresSessionContext, SessionNativeContext};

use culprit_protocol::collector_fleet::ActivityPolicy;

use culprit_model::{ActivityKey, NativeActivityIdentity};

pub type ActivityWait = culprit_protocol::activity::ActivityWait<crate::blocking::NativeLockEvidence>;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct ActivityObservation {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub session_context: Option<Box<ActivitySessionContext>>,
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
    pub last_request_age_ms: Option<String>,
    /// None means the metadata source did not measure transaction state.
    pub open_transactions: Option<u32>,
    pub elapsed_ms: Option<String>,
    pub transaction_age_ms: Option<String>,
    /// These are running totals for different native lifetimes. Never add them or infer a rate from one poll.
    pub session_counters: ActivityCounters,
    pub request_counters: Option<ActivityCounters>,
    pub wait: Option<ActivityWait>,
    pub query_hash: Option<String>,
    /// Source-owned current-statement identity, independent of query hash or SQL text. Native qualification and
    /// observation bounds remain necessary before using it for a later, focused read.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement_identity: Option<NativeIdentity>,
    pub client: Option<ActivityClient>,
    pub statement: DefinitionPayload,
    /// Typed maintenance classification derived once at ingress from the original statement text
    /// before S5 cuts maintenance statements. Carries only a closed enum, never SQL text or relation names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement_maintenance: Option<culprit_model::StatementMaintenance>,
}
// The owner decides what a joined request can qualify without owning the cross-engine activity graph.
impl culprit_mssql::request_work::participant::RequestObservation for ActivityObservation {
    fn is_valid(&self) -> bool {
        self.is_valid()
    }

    fn key(&self) -> &ActivityKey {
        &self.key
    }

    fn scope(&self) -> ActivityScopeBasis {
        self.scope
    }

    fn statement(&self) -> &DefinitionPayload {
        &self.statement
    }

    fn statement_identity(&self) -> Option<&NativeIdentity> {
        self.statement_identity.as_ref()
    }

    fn fits_database(&self, database: &str) -> bool {
        self.database_context_is_consistent(database)
    }

    fn redact_for_grammar(&mut self, grammar: &culprit_model::dialect::grammar::GrammarProfile) {
        self.redact_for_grammar(grammar);
    }

    fn mssql_session_context(&self) -> culprit_mssql::request_work::participant::MssqlSessionContextRef<'_> {
        use culprit_mssql::request_work::participant::MssqlSessionContextRef;
        match self.session_context.as_deref() {
            None => MssqlSessionContextRef::Absent { lifecycle: None },
            Some(context) => match context.native.as_deref() {
                None => MssqlSessionContextRef::Absent { lifecycle: Some(context.lifecycle) },
                Some(SessionNativeContext::Mssql(details)) => {
                    MssqlSessionContextRef::Native { lifecycle: context.lifecycle, details }
                }
                Some(_) => MssqlSessionContextRef::ForeignEngine,
            },
        }
    }
}

impl ActivityObservation {
    pub(crate) fn from_point<Session, Lock>(
        point: culprit_protocol::activity::ActivityPoint<Session, Lock>,
        session: impl FnOnce(Session) -> Option<Box<ActivitySessionContext>>,
        lock: impl FnMut(Lock) -> crate::blocking::NativeLockEvidence,
    ) -> Self {
        Self {
            session_context: session(point.session),
            blocking_status: point.blocking_status,
            waiting_on_lock: point.waiting_on_lock,
            key: point.key,
            idle: point.idle,
            scope: point.scope,
            state: point.state,
            database: point.database,
            command: point.command,
            last_request_age_ms: point.last_request_age_ms,
            open_transactions: point.open_transactions,
            elapsed_ms: point.elapsed_ms,
            transaction_age_ms: point.transaction_age_ms,
            session_counters: point.session_counters,
            request_counters: point.request_counters,
            wait: point.wait.map(|wait| wait.map_native(lock)),
            query_hash: point.query_hash,
            statement_identity: point.statement_identity,
            client: point.client,
            statement: point.statement,
            statement_maintenance: point.statement_maintenance,
        }
    }

    /// Unscoped session-generation authority is test-only and deny-by-default: an absent session context or absent
    /// native details never grants authority. Production consumers must use the engine-scoped checks below.
    #[cfg(test)]
    pub fn has_session_generation_authority(&self) -> bool {
        if !self.key.is_valid() {
            return false;
        }
        culprit_protocol::activity::ActivitySession::has_session_generation_authority(&self.session_context, &self.key)
    }

    /// Engine-scoped session-generation authority: present native details enforce their stricter owner contract;
    /// when native details are absent, the owning profile's declared generation rule decides (refusing if none).
    pub fn has_session_generation_authority_for_profile(&self, profile: &culprit_model::Profile) -> bool {
        ActivitySessionContext::has_authority_for_profile(
            self.session_context.as_deref(),
            &self.key,
            profile,
            SessionNativeContext::fits_engine,
        )
    }

    /// Resolve a built-in engine ID's declared generation rule; unknown engines and engines with no rule refuse.
    pub fn has_session_generation_authority_for_engine(&self, engine: &culprit_model::EngineId) -> bool {
        culprit_portable_roster::profile_for_id(engine)
            .is_some_and(|profile| self.has_session_generation_authority_for_profile(profile))
    }

    /// Reject a conflicting label on claimed request-database context. Other scope bases remain unowned context;
    /// accepting them here does not establish membership in the selected database.
    pub fn database_context_is_consistent(&self, database: &str) -> bool {
        self.scope != ActivityScopeBasis::RequestDatabase
            || self.database.as_deref().is_none_or(|observed| observed == database)
    }

    pub(crate) fn fits_source_scope(&self, source: &CollectionDescription) -> bool {
        let instance =
            source.observation.activity().is_some_and(|frame| frame.scope == culprit_model::MeasurementScope::Server);
        if instance || self.scope == ActivityScopeBasis::InstanceMember {
            return self.scope == ActivityScopeBasis::InstanceMember && source.has_qualified_instance_activity();
        }
        source.target.database().is_none_or(|database| self.database_context_is_consistent(&database.database))
    }
    pub(crate) fn activity_identity(&self) -> culprit_protocol::activity::ActivityIdentity<'_> {
        culprit_protocol::activity::ActivityIdentity {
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
    }

    pub fn is_valid(&self) -> bool {
        self.activity_identity().is_valid()
            && self.session_context.as_deref().is_none_or(|context| context.is_valid_for(&self.key, self.idle))
            && self.wait.as_ref().is_none_or(|wait| wait.is_valid_for(&self.key))
    }
    /// Canonical publication and retained frames use the same source/clock guard for optional native points.
    pub(crate) fn native_locks_fit_source(&self, source: &CollectionDescription) -> bool {
        self.wait.as_ref().and_then(|wait| wait.resources.as_ref()).is_none_or(|resources| {
            resources
                .iter()
                .all(|resource| resource.native.as_deref().is_none_or(|native| native.accepts_source(source)))
        })
    }

    pub fn redact_for_grammar(&mut self, grammar: &culprit_model::dialect::grammar::GrammarProfile) {
        self.statement.redact_for_grammar(grammar);
        if !self.statement.is_available() {
            self.statement_maintenance = None;
        }
    }
    pub fn counters(&self) -> &ActivityCounters {
        self.request_counters.as_ref().unwrap_or(&self.session_counters)
    }
    fn timing(&self) -> ActivityTiming<'_> {
        ActivityTiming {
            scope: self.scope,
            blocking_status: self.blocking_status,
            idle: self.idle,
            open_transactions: self.open_transactions,
            elapsed_ms: self.elapsed_ms.as_deref(),
            waiting_on_lock: self.waiting_on_lock,
            wait_elapsed_ms: self.wait.as_ref().and_then(|wait| wait.elapsed_ms.as_deref()),
        }
    }
    pub fn blocking_uncertain(&self, policy: &ActivityPolicy) -> bool {
        self.timing().blocking_uncertain(&self.key, policy, false)
    }
    #[cfg(test)]
    pub fn conditions(&self, policy: &ActivityPolicy) -> Vec<ActivityCondition> {
        self.timing().conditions(self, policy, false, self.has_session_generation_authority())
    }
    pub fn conditions_for_engine(
        &self,
        policy: &ActivityPolicy,
        engine: &culprit_model::EngineId,
    ) -> Vec<ActivityCondition> {
        self.timing().conditions(self, policy, false, self.has_session_generation_authority_for_engine(engine))
    }
}

use culprit_model::ActivityScopeBasis;

pub struct ActivityEvidence {
    pub observations: Vec<ActivityObservation>,
    pub blocking: Vec<BlockingObservation>,
    pub conditions: BTreeMap<ActivityKey, Vec<ActivityCondition>>,
    pub uncertain: BTreeSet<ActivityKey>,
}
impl ActivityEvidence {
    /// All native owner relationships in one validated frame, without applying incident-age selection policy.
    pub fn blocking_observations_for_profile(
        rows: &[ActivityObservation],
        profile: &culprit_model::Profile,
    ) -> Result<Vec<BlockingObservation>> {
        let index =
            ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_profile(profile))?;
        Ok(index.blocking_observations())
    }
    pub fn blocking_observations_for_engine(
        rows: &[ActivityObservation],
        engine: &culprit_model::EngineId,
    ) -> Result<Vec<BlockingObservation>> {
        let index = ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?;
        Ok(index.blocking_observations())
    }
    pub fn blocking_for_frame(frame: &ActivityFrameEvidence<'_>) -> Vec<BlockingObservation> {
        frame.index().blocking_observations()
    }
    pub fn validate(rows: &[ActivityObservation]) -> Result<()> {
        ActivityIndex::validate(rows)
    }
    pub fn validate_references<'a>(rows: impl IntoIterator<Item = &'a ActivityObservation>) -> Result<()> {
        ActivityIndex::validate(rows)
    }
    /// Validate one supplied population and return only its recorded native-generation refusals. Absence from
    /// this set supplies no source, scope, complete-population or positive generation authority.
    pub fn disqualified_session_generations_for_profile<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
        profile: &culprit_model::Profile,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        Ok(ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_profile(profile))?
            .into_disqualified_sessions())
    }
    pub fn disqualified_session_generations_for_engine<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
        engine: &culprit_model::EngineId,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        Ok(ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?
            .into_disqualified_sessions())
    }
    /// Recorded refusals from borrowed points only. Repeated workers and different observed generations do not
    /// form a complete Activity frame; absence here supplies no positive generation or population authority.
    pub fn observed_session_generation_refusals_for_profile<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
        profile: &culprit_model::Profile,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        ActivityIndex::observed_generation_refusals(rows, |row| {
            row.has_session_generation_authority_for_profile(profile)
        })
    }
    pub fn observed_session_generation_refusals_for_engine<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
        engine: &culprit_model::EngineId,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        ActivityIndex::observed_generation_refusals(rows, |row| row.has_session_generation_authority_for_engine(engine))
    }
    /// Follow previously observed blockers when current native lock details cannot establish their status.
    pub fn context_for_profile(
        rows: &[ActivityObservation],
        roots: &BTreeSet<ActivityKey>,
        profile: &culprit_model::Profile,
    ) -> Result<BTreeSet<ActivityKey>> {
        let index =
            ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_profile(profile))?;
        Ok(culprit_protocol::activity::all_observed(&roots.iter().cloned().collect::<Vec<_>>(), &index))
    }
    pub fn context_for_engine(
        rows: &[ActivityObservation],
        roots: &BTreeSet<ActivityKey>,
        engine: &culprit_model::EngineId,
    ) -> Result<BTreeSet<ActivityKey>> {
        let index = ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?;
        Ok(culprit_protocol::activity::all_observed(&roots.iter().cloned().collect::<Vec<_>>(), &index))
    }
    /// Select the same generation-qualified owner context under the shared focused-reader bounds.
    /// This bounds a retained frame traversal, not native server work or a complete lock population.
    pub fn bounded_context_for_engine(
        rows: &[ActivityObservation],
        roots: &BTreeSet<ActivityKey>,
        max_participants: u32,
        engine: &culprit_model::EngineId,
    ) -> Result<BlockingContextSelection> {
        let index = ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?;
        culprit_protocol::activity::bounded_context_for_index(&index, roots, max_participants)
    }
    pub fn context_for_frame(
        frame: &ActivityFrameEvidence<'_>,
        roots: &BTreeSet<ActivityKey>,
    ) -> BTreeSet<ActivityKey> {
        culprit_protocol::activity::all_observed(&roots.iter().cloned().collect::<Vec<_>>(), frame.index())
    }
    #[cfg(test)]
    pub fn select(rows: &[ActivityObservation], policy: &ActivityPolicy) -> Result<Self> {
        let index = ActivityIndex::with_authority(rows, ActivityObservation::has_session_generation_authority)?;
        Self::select_index(&index, policy, false)
    }
    pub fn select_for_profile(
        rows: &[ActivityObservation],
        policy: &ActivityPolicy,
        profile: &culprit_model::Profile,
    ) -> Result<Self> {
        let index =
            ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_profile(profile))?;
        Self::select_index(&index, policy, false)
    }
    pub fn select_for_engine(
        rows: &[ActivityObservation],
        policy: &ActivityPolicy,
        engine: &culprit_model::EngineId,
    ) -> Result<Self> {
        let index = ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?;
        Self::select_index(&index, policy, false)
    }
    pub fn select_frame(frame: &ActivityFrameEvidence<'_>, policy: &ActivityPolicy) -> Result<Self> {
        Self::select_index(frame.index(), policy, frame.source().has_qualified_instance_activity())
    }
    fn select_index(index: &ActivityIndex<'_>, policy: &ActivityPolicy, instance_member: bool) -> Result<Self> {
        let selection = index.select_activity(policy, instance_member, ActivityObservation::timing)?;
        let observations = selection.keys.iter().map(|key| (*index.by_key()[key]).clone()).collect();
        Ok(Self {
            observations,
            blocking: selection.blocking,
            conditions: selection.conditions,
            uncertain: selection.uncertain,
        })
    }
}

pub(super) type ActivityIndex<'a> = culprit_protocol::activity::ActivityIndex<'a, ActivityObservation>;

impl culprit_protocol::activity::ActivityFrameEntry for ActivityObservation {
    fn activity_key(&self) -> &ActivityKey {
        &self.key
    }

    fn blocking_owners(&self) -> &[ActivityWaitOwner] {
        self.wait.as_ref().map_or_else(|| &[][..], |wait| wait.owners.as_slice())
    }

    fn current_statement_identity(&self) -> Option<&NativeIdentity> {
        self.statement_identity.as_ref()
    }

    fn entry_is_valid(&self) -> bool {
        ActivityObservation::is_valid(self)
    }
}

#[cfg(test)]
mod baseline_tests;
#[cfg(test)]
pub(crate) mod tests;
