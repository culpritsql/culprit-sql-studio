//! Provider-neutral activity facts and bounded selection of persistent issues and their blocker context.
use culprit_protocol::activity::BlockingContextSelection;
pub use culprit_protocol::{
    ActivityBlockingStatus, ActivityCondition, ActivityDetailStatus, ActivityPopulation, ActivityProgress,
    ActivityReferenceCoverage, ActivitySnapshotDescription, ActivityWaitClass, ActivityWaitOwner, BlockingObservation,
    TransactionWaitOwner, UnknownWaitOwner,
};

use super::{
    ActivityClient, ActivityFrameEvidence, CollectionDescription, CollectionStop, DefinitionPayload, Deserialize,
    NativeIdentity, Result, Serialize, TS,
};
pub use culprit_protocol::activity::{ActivityCounters, RequestResourceCounters};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
mod context;
mod session_context;
pub use session_context::{
    ActivitySessionContext, MssqlIdleSessionConnection, MssqlSessionContext, MssqlSessionTimeTokens,
    MysqlSessionContext, PostgresSessionContext, SessionLifecycle, SessionNativeContext,
};

pub use culprit_protocol::collector_fleet::ActivityPolicy;

pub use culprit_model::{ActivityKey, NativeActivityIdentity};

use culprit_protocol::activity::MAX_ACTIVITY_LOCK_RESOURCES;

pub type ActivityWait = culprit_protocol::activity::ActivityWait<crate::blocking::NativeLockEvidence>;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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

    fn redact_for_grammar(&mut self, grammar: &crate::dialect::GrammarProfile) {
        self.redact_for_grammar(grammar);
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
        }
    }

    /// Unscoped session-generation authority is deny-by-default: an absent session context or absent native
    /// details never grants authority. Consumers that know the owning engine use the engine-scoped checks below.
    pub fn has_session_generation_authority(&self) -> bool {
        if !self.key.is_valid() {
            return false;
        }
        culprit_protocol::activity::ActivitySession::has_session_generation_authority(&self.session_context, &self.key)
    }

    /// Engine-scoped session-generation authority: present native details enforce their stricter owner contract;
    /// when native details are absent, the owning profile's declared generation rule decides (refusing if none).
    pub fn has_session_generation_authority_for_profile(&self, profile: &crate::Profile) -> bool {
        if !self.key.is_valid() {
            return false;
        }
        match self.session_context.as_deref() {
            Some(context) => {
                if matches!(context.lifecycle, SessionLifecycle::PoolResetPrelogin | SessionLifecycle::Connecting) {
                    return false;
                }
                match context.native.as_deref() {
                    Some(native) => {
                        native.fits_engine(profile.id)
                            && culprit_protocol::activity::NativeSessionDetails::has_established_generation(
                                native, &self.key,
                            )
                    }
                    None => profile.has_established_session_generation(
                        &self.key.session.id,
                        &self.key.session.generation,
                        self.key.request.as_ref().map(|request| (request.id.as_str(), request.generation.as_str())),
                        self.key.transaction.as_deref(),
                    ),
                }
            }
            None => profile.has_established_session_generation(
                &self.key.session.id,
                &self.key.session.generation,
                self.key.request.as_ref().map(|request| (request.id.as_str(), request.generation.as_str())),
                self.key.transaction.as_deref(),
            ),
        }
    }

    /// Resolve a built-in engine ID's declared generation rule; unknown engines and engines with no rule refuse.
    pub fn has_session_generation_authority_for_engine(&self, engine: &crate::EngineId) -> bool {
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
            source.observation.activity().is_some_and(|frame| frame.scope == crate::MeasurementScope::Server);
        if instance || self.scope == ActivityScopeBasis::InstanceMember {
            return self.scope == ActivityScopeBasis::InstanceMember && source.has_qualified_instance_activity();
        }
        source.target.database().is_none_or(|database| self.database_context_is_consistent(&database.database))
    }
    pub fn is_valid(&self) -> bool {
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
        .is_valid()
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

    pub fn redact_for_grammar(&mut self, grammar: &crate::dialect::GrammarProfile) {
        if let DefinitionPayload::Available { text, .. } = &self.statement {
            self.statement = DefinitionPayload::sql_with_grammar(text, grammar);
        }
    }
    pub fn counters(&self) -> &ActivityCounters {
        self.request_counters.as_ref().unwrap_or(&self.session_counters)
    }
    pub fn blocking_uncertain(&self, policy: &ActivityPolicy) -> bool {
        self.blocking_uncertain_in_frame(policy, false)
    }
    fn blocking_uncertain_in_frame(&self, policy: &ActivityPolicy, instance_member: bool) -> bool {
        self.blocking_status == ActivityBlockingStatus::Unknown
            && self.scope_allows_diagnosis(instance_member)
            && self.key.request.is_some()
            && self
                .elapsed_ms
                .as_deref()
                .and_then(|value| value.parse::<u64>().ok())
                .is_some_and(|age| age >= policy.blocked_after_ms.into())
    }
    pub fn conditions(&self, policy: &ActivityPolicy) -> Vec<ActivityCondition> {
        self.conditions_in_frame(policy, false, self.has_session_generation_authority())
    }
    pub fn conditions_for_engine(&self, policy: &ActivityPolicy, engine: &crate::EngineId) -> Vec<ActivityCondition> {
        self.conditions_in_frame(policy, false, self.has_session_generation_authority_for_engine(engine))
    }
    fn scope_allows_diagnosis(&self, instance_member: bool) -> bool {
        match self.scope {
            ActivityScopeBasis::OtherDatabase | ActivityScopeBasis::BlockingReference => false,
            ActivityScopeBasis::InstanceMember => instance_member,
            _ => true,
        }
    }
    fn conditions_in_frame(
        &self,
        policy: &ActivityPolicy,
        instance_member: bool,
        session_authority: bool,
    ) -> Vec<ActivityCondition> {
        let mut conditions = Vec::new();
        if !session_authority || !self.scope_allows_diagnosis(instance_member) {
            return conditions;
        }
        if self.key.request.is_some() {
            if self
                .elapsed_ms
                .as_ref()
                .and_then(|value| value.parse::<u64>().ok())
                .is_some_and(|value| value >= u64::from(policy.running_after_ms))
            {
                conditions.push(ActivityCondition::LongRunning);
            }
            if self.wait.as_ref().is_some_and(|wait| {
                (self.waiting_on_lock == Some(true) || wait.owners.iter().any(ActivityWaitOwner::is_blocker))
                    && wait
                        .elapsed_ms
                        .as_ref()
                        .and_then(|value| value.parse::<u64>().ok())
                        .is_some_and(|value| value >= u64::from(policy.blocked_after_ms))
            }) {
                conditions.push(ActivityCondition::Blocked);
            }
        }
        conditions
    }
}

pub use culprit_model::ActivityScopeBasis;

pub struct ActivityEvidence {
    pub observations: Vec<ActivityObservation>,
    pub blocking: Vec<BlockingObservation>,
    pub conditions: BTreeMap<ActivityKey, Vec<ActivityCondition>>,
    pub uncertain: BTreeSet<ActivityKey>,
}
impl ActivityEvidence {
    /// All native owner relationships in one validated frame, without applying incident-age selection policy.
    pub fn blocking_observations(rows: &[ActivityObservation]) -> Result<Vec<BlockingObservation>> {
        let index = ActivityIndex::new(rows)?;
        Ok(blocking_observations(&index, rows))
    }
    pub fn blocking_observations_for_profile(
        rows: &[ActivityObservation],
        profile: &crate::Profile,
    ) -> Result<Vec<BlockingObservation>> {
        let index =
            ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_profile(profile))?;
        Ok(blocking_observations(&index, rows))
    }
    pub fn blocking_observations_for_engine(
        rows: &[ActivityObservation],
        engine: &crate::EngineId,
    ) -> Result<Vec<BlockingObservation>> {
        let index = ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?;
        Ok(blocking_observations(&index, rows))
    }
    pub fn blocking_for_frame(frame: &ActivityFrameEvidence<'_>) -> Vec<BlockingObservation> {
        let rows = frame.rows().map(|row| row.observation.clone()).collect::<Vec<_>>();
        blocking_observations(frame.index(), &rows)
    }
    pub fn validate(rows: &[ActivityObservation]) -> Result<()> {
        ActivityIndex::new(rows).map(|_| ())
    }
    pub fn validate_references<'a>(rows: impl IntoIterator<Item = &'a ActivityObservation>) -> Result<()> {
        ActivityIndex::new(rows).map(|_| ())
    }
    /// Validate one supplied population and return only its recorded native-generation refusals. Absence from
    /// this set supplies no source, scope, complete-population or positive generation authority.
    pub fn disqualified_session_generations<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        Ok(ActivityIndex::new(rows)?.into_disqualified_sessions())
    }
    pub fn disqualified_session_generations_for_profile<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
        profile: &crate::Profile,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        Ok(ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_profile(profile))?
            .into_disqualified_sessions())
    }
    pub fn disqualified_session_generations_for_engine<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
        engine: &crate::EngineId,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        Ok(ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?
            .into_disqualified_sessions())
    }
    /// Recorded refusals from borrowed points only. Repeated workers and different observed generations do not
    /// form a complete Activity frame; absence here supplies no positive generation or population authority.
    pub fn observed_session_generation_refusals<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        Self::observed_session_generation_refusals_with(rows, ActivityObservation::has_session_generation_authority)
    }
    pub fn observed_session_generation_refusals_for_profile<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
        profile: &crate::Profile,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        Self::observed_session_generation_refusals_with(rows, |row| {
            row.has_session_generation_authority_for_profile(profile)
        })
    }
    pub fn observed_session_generation_refusals_for_engine<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
        engine: &crate::EngineId,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        Self::observed_session_generation_refusals_with(rows, |row| {
            row.has_session_generation_authority_for_engine(engine)
        })
    }
    fn observed_session_generation_refusals_with<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
        mut has_authority: impl FnMut(&'a ActivityObservation) -> bool,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        let mut refused = BTreeSet::new();
        for row in rows {
            if !row.is_valid() {
                return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
            }
            if !has_authority(row) {
                refused.insert(row.key.session.clone());
            }
        }
        Ok(refused)
    }
    /// Follow previously observed blockers when current native lock details cannot establish their status.
    pub fn context_for(rows: &[ActivityObservation], roots: &BTreeSet<ActivityKey>) -> Result<BTreeSet<ActivityKey>> {
        let index = ActivityIndex::new(rows)?;
        Ok(culprit_protocol::activity::all_observed(&roots.iter().cloned().collect::<Vec<_>>(), &index))
    }
    pub fn context_for_profile(
        rows: &[ActivityObservation],
        roots: &BTreeSet<ActivityKey>,
        profile: &crate::Profile,
    ) -> Result<BTreeSet<ActivityKey>> {
        let index =
            ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_profile(profile))?;
        Ok(culprit_protocol::activity::all_observed(&roots.iter().cloned().collect::<Vec<_>>(), &index))
    }
    pub fn context_for_engine(
        rows: &[ActivityObservation],
        roots: &BTreeSet<ActivityKey>,
        engine: &crate::EngineId,
    ) -> Result<BTreeSet<ActivityKey>> {
        let index = ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?;
        Ok(culprit_protocol::activity::all_observed(&roots.iter().cloned().collect::<Vec<_>>(), &index))
    }
    /// Select the same generation-qualified owner context under the shared focused-reader bounds.
    /// This bounds a retained frame traversal, not native server work or a complete lock population.
    pub fn bounded_context_for(
        rows: &[ActivityObservation],
        roots: &BTreeSet<ActivityKey>,
        max_participants: u32,
    ) -> Result<BlockingContextSelection> {
        culprit_protocol::activity::bounded_context_for(rows, roots, max_participants)
    }
    pub fn bounded_context_for_engine(
        rows: &[ActivityObservation],
        roots: &BTreeSet<ActivityKey>,
        max_participants: u32,
        engine: &crate::EngineId,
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
    pub fn select(rows: &[ActivityObservation], policy: &ActivityPolicy) -> Result<Self> {
        Self::select_index(&ActivityIndex::new(rows)?, policy, false)
    }
    pub fn select_for_profile(
        rows: &[ActivityObservation],
        policy: &ActivityPolicy,
        profile: &crate::Profile,
    ) -> Result<Self> {
        let index =
            ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_profile(profile))?;
        Self::select_index(&index, policy, false)
    }
    pub fn select_for_engine(
        rows: &[ActivityObservation],
        policy: &ActivityPolicy,
        engine: &crate::EngineId,
    ) -> Result<Self> {
        let index = ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?;
        Self::select_index(&index, policy, false)
    }
    pub fn select_frame(frame: &ActivityFrameEvidence<'_>, policy: &ActivityPolicy) -> Result<Self> {
        Self::select_index(frame.index(), policy, frame.source().has_qualified_instance_activity())
    }
    fn select_index(index: &ActivityIndex<'_>, policy: &ActivityPolicy, instance_member: bool) -> Result<Self> {
        policy.validate()?;
        let mut conditions: BTreeMap<_, _> = index
            .by_key()
            .values()
            .filter(|row| index.has_session_generation_authority(&row.key.session))
            .filter_map(|row| {
                let conditions = row.conditions_in_frame(policy, instance_member, true);
                (!conditions.is_empty()).then(|| (row.key.clone(), conditions))
            })
            .collect();
        let blocked_roots: Vec<_> = conditions
            .iter()
            .filter(|(_, conditions)| conditions.contains(&ActivityCondition::Blocked))
            .map(|(key, _)| key.clone())
            .collect();
        let blocked_context = culprit_protocol::activity::all_observed(&blocked_roots, index);
        for key in &blocked_context {
            let row = index.by_key()[key];
            if index.has_session_generation_authority(&row.key.session)
                && row.scope_allows_diagnosis(instance_member)
                && row.idle
                && row.key.request.is_none()
                && row.key.transaction.is_some()
                && row.open_transactions.is_some_and(|count| count > 0)
            {
                conditions.entry(key.clone()).or_default().push(ActivityCondition::IdleBlocker);
            }
        }
        let uncertain: BTreeSet<_> = index
            .by_key()
            .values()
            .filter(|row| row.blocking_uncertain_in_frame(policy, instance_member))
            .map(|row| row.key.clone())
            .collect();
        let roots = conditions.keys().chain(uncertain.iter()).cloned().collect::<Vec<_>>();
        let selected = culprit_protocol::activity::all_observed(&roots, index);
        let observations: Vec<_> = selected.iter().map(|key| (*index.by_key()[key]).clone()).collect();
        let blocking = blocking_observations(index, &observations);
        Ok(Self { observations, blocking, conditions, uncertain })
    }
}

fn blocking_observations(index: &ActivityIndex<'_>, rows: &[ActivityObservation]) -> Vec<BlockingObservation> {
    rows.iter()
        .filter(|row| row.key.request.is_some() && index.has_session_generation_authority(&row.key.session))
        .flat_map(|row| {
            row.wait.iter().flat_map(|wait| &wait.owners).filter(|owner| owner.is_blocker()).map(move |owner| {
                let owner_observed =
                    owner.session().is_some_and(|session| index.has_session_generation_authority(&session));
                BlockingObservation { waiter: row.key.clone(), owner: owner.clone(), owner_observed }
            })
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub(super) type ActivityIndex<'a> = culprit_protocol::activity::ActivityIndex<'a, ActivityObservation>;

impl culprit_protocol::activity::ActivityFrameParticipant for ActivityObservation {
    fn activity_key(&self) -> &ActivityKey {
        &self.key
    }

    fn blocking_owners(&self) -> &[ActivityWaitOwner] {
        self.wait.as_ref().map_or_else(|| &[][..], |wait| wait.owners.as_slice())
    }

    fn current_statement_identity(&self) -> Option<&NativeIdentity> {
        self.statement_identity.as_ref()
    }

    fn is_valid(&self) -> bool {
        ActivityObservation::is_valid(self)
    }

    fn has_session_generation_authority(&self) -> bool {
        ActivityObservation::has_session_generation_authority(self)
    }
}

#[cfg(test)]
mod baseline_tests;
#[cfg(test)]
pub(crate) mod tests;
