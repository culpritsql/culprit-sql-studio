//! An admitted lookup binds one original participant and native identity to its source receipt.
use super::{
    ActivityLock, ActivityPoint, ActivitySessionContext, ActivitySnapshotDescription, ActivityWaitClass, AskedChain,
    NativeSessionDetails,
};
use crate::{
    CollectionSubject, CollectionTarget, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity,
    SourcePartition, StatementPayload, TelemetryStream, capture_id,
    collector_fleet::MissingIdentity,
    invalid_page,
    request_work::RequestOrigin,
    secondary_recovery::{RecoveryFocus, RecoveryRequest},
    valid_key,
};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::{
    ActivityScopeBasis, EngineId, NativeIdentity, Profile, Result, UtcInstant,
    plan::{DefinitionPayload, digest},
    time::canonical_time,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The session and lock payloads retain the original reader's types.
pub type RequestPoint<N, L> = ActivityPoint<Option<Box<ActivitySessionContext<N>>>, L>;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
pub enum SnapshotSelectionFocus<Row> {
    Request(Box<ActivityRequestFocus<Row>>),
    /// The read also brings what these others ran, and the request itself.
    RequestAmongOthers {
        focus: Box<ActivityRequestFocus<Row>>,
        others: AskedChain,
    },
    Wait {
        focus: Box<ActivityWaitFocus<Row>>,
        /// The others who waited for the same. The read also brings what they and the request itself ran. `None` if
        /// nobody has to ask for that.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        waiters: Option<AskedChain>,
    },
}

impl<Row> SnapshotSelectionFocus<Row> {
    pub fn participant(&self) -> &ActivityRequestFocus<Row> {
        match self {
            Self::Request(focus) | Self::RequestAmongOthers { focus, .. } => focus,
            Self::Wait { focus, .. } => focus.participant(),
        }
    }

    /// Those whose texts the read brings as well.
    pub fn others(&self) -> Option<&AskedChain> {
        match self {
            Self::Request(_) => None,
            Self::RequestAmongOthers { others, .. } => Some(others),
            Self::Wait { waiters, .. } => waiters.as_ref(),
        }
    }
}

/// A heterogeneous activity row needs the profile selected by its capture.
pub trait RequestSession: NativeSessionDetails {
    fn profile_for_engine(engine: &EngineId) -> Option<&'static Profile>;
    /// Whether a request can still wait after its last statement has ended. A follow-up may then name the request
    /// alone. Any other engine must name the statement it asks about.
    fn waits_between_statements(engine: &EngineId) -> bool;
    /// Whether the read that finds who waits for whom also brings the statement of a request that waits for nobody.
    fn reads_one_as_a_chain(engine: &EngineId) -> bool;
}

/// Whom a question about a request is about. The poll that saw the request decides it, so nothing has to store it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestSubject {
    /// The request, or at least its session, was in the database that the poll looked at.
    Database,
    /// The poll looked at everybody on a server that names itself and when it started. The database of the request is
    /// only shown there. It proves nothing.
    Server,
}

impl RequestSubject {
    pub fn of(target: &CollectionTarget, partition: &SourcePartition, scope: ActivityScopeBasis) -> Option<Self> {
        match target {
            CollectionTarget::Database(_) => {
                matches!(scope, ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::SessionDatabase)
                    .then_some(Self::Database)
            }
            CollectionTarget::Shared(server) => (scope == ActivityScopeBasis::InstanceMember
                && partition.epoch_for_member(server).is_some())
            .then_some(Self::Server),
            CollectionTarget::ConfiguredConnection(_) => None,
        }
    }

    /// The same if the request itself has to work there. That its session came from a database isn't enough then.
    pub fn of_work(target: &CollectionTarget, partition: &SourcePartition, scope: ActivityScopeBasis) -> Option<Self> {
        Self::of(target, partition, scope).filter(|_| scope != ActivityScopeBasis::SessionDatabase)
    }
}

/// An original snapshot with the scope derived from its capture.
pub struct OriginalActivity<'a> {
    pub source: &'a str,
    pub scope_id: String,
    pub snapshot: &'a ActivitySnapshotDescription,
}

/// A focused lookup can name a different capture from its parent.
pub trait ActivityFocusSource: crate::source_observation::CollectionSource {
    fn activity_snapshot(&self) -> Option<&ActivitySnapshotDescription>;
    fn original_activity(&self) -> Option<OriginalActivity<'_>>;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, owner = Self::admission_owner)]
pub struct ActivityRequestFocus<Row> {
    pub parent: DiagnosticEvidenceRef,
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    /// Observed database updateability at the parent point, not routing intent, permission or member identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub database_writable: Option<bool>,
    pub source: String,
    /// The run of the server that was read. `None` only if the poll said that its server hides it, see
    /// [`HiddenStart`](culprit_model::coverage::HiddenStart).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub epoch: Option<String>,
    /// The original native observation clock, distinct from a later lookup's bounds.
    pub original_observed_at: String,
    /// Original SQL availability, counters and client context remain owned by this exact parent row.
    pub original: Row,
    /// The source's own token of the statement; a query hash or display SQL is insufficient. It is absent when the
    /// original row recorded a request without an active statement. A later statement never fills it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement_identity: Option<NativeIdentity>,
}

impl<Row> ActivityRequestFocus<Row> {
    fn admission_owner(&self) -> Option<EngineId> {
        Some(self.target.engine())
    }
}

/// How much text goes along with a question about a request. The question stands twice in the file of its capture, and
/// that file has a limit. The row that the question names as its parent keeps every text in full.
pub const MAX_QUESTION_TEXT_BYTES: usize = 4 * 1024;

impl<N: NativeSessionDetails, L> RequestPoint<N, L> {
    /// The digest of the statement and of the plan that this request runs, as its server names them. Requests of one
    /// database that share it do the same work. None if the server doesn't name both.
    pub fn statement_plan(&self) -> Option<String> {
        let plan = self.session_context.as_deref()?.native.as_deref()?.plan_id()?;
        let work = ("statement-plan-v1", self.database.as_deref(), self.query_hash.as_deref()?, plan);
        serde_json::to_vec(&work).ok().map(|bytes| digest(&bytes))
    }
}

impl<N: NativeSessionDetails, L> ActivityRequestFocus<RequestPoint<N, L>> {
    pub fn subject(&self) -> Option<RequestSubject> {
        RequestSubject::of(&self.target, &self.partition, self.original.scope)
    }

    /// Whether the request itself works in what the question is about, and not only its session.
    pub fn works_in_its_subject(&self) -> bool {
        RequestSubject::of_work(&self.target, &self.partition, self.original.scope).is_some()
    }

    /// Whether a later row of this request is still about the same subject.
    pub fn keeps_its_subject(&self, row: &RequestPoint<N, L>) -> bool {
        match RequestSubject::of(&self.target, &self.partition, row.scope) {
            Some(RequestSubject::Database) => {
                self.target.database().is_some_and(|target| row.database.as_deref() == Some(target.database.as_str()))
            }
            Some(RequestSubject::Server) => true,
            None => false,
        }
    }

    /// A native wait may be attributed to named work only on its own database or server.
    fn named_local_wait_type(&self) -> Option<&str> {
        self.partition.member()?;
        if self.original.work() == super::RequestWork::Unnamed || !self.works_in_its_subject() {
            return None;
        }
        self.original.wait.as_ref()?.native_type.as_deref().filter(|wait| !wait.is_empty())
    }

    /// Since when the request runs, or at least since a poll saw it.
    pub fn runs_since(&self) -> Option<DateTime<Utc>> {
        let seen = UtcInstant::parse(&self.original_observed_at).ok()?.datetime();
        let ran = self.original.elapsed_ms.map_or(0, |elapsed| elapsed.get());
        seen.checked_sub_signed(TimeDelta::try_milliseconds(i64::try_from(ran).ok()?)?)
    }

    /// Whether what a read saw of `asked` at this time is also true for this request: it ran the same statement with the
    /// same plan in the same place, and it had already begun. A later run gets a read of its own.
    pub fn did_the_same(&self, asked: &Self, seen_at: &str) -> bool {
        let work = self.original.statement_plan();
        work.is_some()
            && work == asked.original.statement_plan()
            && (&self.target, &self.partition) == (&asked.target, &asked.partition)
            && UtcInstant::parse(seen_at)
                .is_ok_and(|seen| self.runs_since().is_some_and(|began| began <= seen.datetime()))
    }
}

impl<N: RequestSession, L: ActivityLock> ActivityRequestFocus<RequestPoint<N, L>> {
    /// The caller authenticates the row and its receipt. A later lookup cannot provide a missing part, so the
    /// inner error names the first one, from the server down to the statement.
    pub fn from_original(
        source: &impl ActivityFocusSource,
        original: &RequestPoint<N, L>,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<std::result::Result<Self, MissingIdentity>>
    where
        RequestPoint<N, L>: Clone,
    {
        let parent = source.original_activity().ok_or_else(|| culprit_model::locate_error!(invalid_page()))?;
        let native = parent.snapshot;
        let (target, partition) = source.target_partition();
        if !native.is_valid() || parent.scope_id != reference.source_scope_id {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        if native.coverage.hidden_start.is_none() {
            if native.epoch.is_none() {
                return Ok(Err(MissingIdentity::Epoch));
            }
            if !partition.is_qualified() {
                return Ok(Err(partition.missing_part().unwrap_or(MissingIdentity::Member)));
            }
        }
        if !N::profile_for_engine(&target.engine())
            .is_some_and(|profile| original.has_session_generation_authority_for_profile(profile))
        {
            return Ok(Err(MissingIdentity::Session));
        }
        if RequestSubject::of(target, partition, original.scope).is_none() {
            return Ok(Err(MissingIdentity::Database));
        }
        let between_statements = original.key.request.is_some() && N::waits_between_statements(&target.engine());
        if original.statement_identity.is_none() && !between_statements {
            return Ok(Err(MissingIdentity::Statement));
        }
        let focus = Self {
            parent: reference.clone(),
            target: target.clone(),
            partition: partition.clone(),
            database_writable: native.database_writable,
            source: parent.source.to_owned(),
            epoch: native.epoch.clone(),
            original_observed_at: native.at.clone(),
            original: original.clone().with_a_short_text(),
            statement_identity: original.statement_identity.clone(),
        };
        if !focus.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(Ok(focus))
    }

    pub fn request_origin(&self) -> RequestOrigin<'_> {
        RequestOrigin {
            target: &self.target,
            partition: &self.partition,
            database_writable: self.database_writable,
            observed_at: &self.original_observed_at,
            actor: &self.original.key,
            statement_identity: self.statement_identity.as_ref(),
            code: self.original.code.as_ref().map(|code| &code.identity),
        }
    }

    /// The current read's native owner cannot fill a missing original member. If the poll and this read hide when the
    /// server was started, the session names the server.
    pub fn matches_original_scope(&self, context: &NativeReadContext) -> bool {
        self.is_valid() && self.request_origin().follows_scope(context)
    }

    /// Unlike a later execution, a saved basis must identify the exact original
    /// acquisition, including the native member, role and the time of this request.
    pub fn matches_original_capture(&self, parent: &DiagnosticEvidenceRef, context: &NativeReadContext) -> bool {
        self.parent == *parent
            && self.target == context.target
            && self.matches_original_scope(context)
            && culprit_model::ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.original_observed_at))
    }

    /// A shared follow-up needs the original native member; a database route cannot confer shared authority.
    pub fn is_valid_for(&self, subject: &CollectionSubject) -> bool {
        self.is_valid()
            && match subject {
                CollectionSubject::Database => true,
                CollectionSubject::ConfiguredConnection { .. } => false,
                CollectionSubject::Shared { resource } => self.partition.epoch_for_member(resource).is_some(),
            }
    }

    /// Whether a read of this subject looks where the request was seen: in the same database, or on the same server.
    pub fn was_seen_in(&self, subject: &CollectionSubject) -> bool {
        subject.is_where(&self.target)
    }

    /// A shared follow-up needs a qualified partition on the requested member.
    pub fn validate_shared_participant(&self, subject: &CollectionSubject, partition: &SourcePartition) -> Result<()> {
        let CollectionSubject::Shared { resource } = subject else {
            return Err(culprit_model::locate_error!(invalid_page()));
        };
        if !self.is_valid_for(subject) || partition.epoch_for_member(resource).is_none() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(())
    }

    /// Scope consistency only. The native reader still rechecks the original participant and both resource owners;
    /// the caller separately authenticates the original parent. Database and instance epochs have distinct meaning.
    pub fn matches_capture_scope(&self, source: &impl ActivityFocusSource) -> bool {
        source.partition_is_consistent() && self.matches_target_partition(source)
    }

    /// The partition validator compares the original owner without re-entering source validation.
    pub fn matches_target_partition(&self, source: &impl ActivityFocusSource) -> bool {
        if !self.is_valid() {
            return false;
        }
        let (target, partition) = source.target_partition();
        match target {
            CollectionTarget::Database(_) => self.target == *target && self.partition == *partition,
            CollectionTarget::ConfiguredConnection(_) => false,
            CollectionTarget::Shared(_) if self.target == *target => self.partition == *partition,
            CollectionTarget::Shared(resource) => {
                self.partition.epoch_for_member(resource).is_some() && partition.epoch_for_member(resource).is_some()
            }
        }
    }

    /// A qualified original capture must contain this same participant and parent receipt.
    pub fn matches_frame(
        &self,
        frame: &super::ActivityFrameEvidence<'_, RequestPoint<N, L>, impl ActivityFocusSource>,
    ) -> bool
    where
        RequestPoint<N, L>: Clone + PartialEq,
    {
        frame
            .established_row(&self.original.key)
            .is_some_and(|(row, receipt)| self.matches_parent(frame.source(), row, receipt))
    }

    /// Whether the question took this row along. A long text stays behind.
    pub fn is_about(&self, row: &RequestPoint<N, L>) -> bool
    where
        RequestPoint<N, L>: Clone + PartialEq,
    {
        row.clone().with_a_short_text() == self.original
    }

    /// The caller resolves the exact receipt through the outbox/recovery owner before invoking this comparison.
    pub fn matches_parent(
        &self,
        source: &impl ActivityFocusSource,
        original: &RequestPoint<N, L>,
        reference: &DiagnosticEvidenceRef,
    ) -> bool
    where
        RequestPoint<N, L>: Clone + PartialEq,
    {
        let (target, partition) = source.target_partition();
        self.is_valid()
            && *reference == self.parent
            && self.is_about(original)
            && self.target.same_resource(target)
            && self.partition == *partition
            && source.original_activity().is_some_and(|parent| {
                let snapshot = parent.snapshot;
                self.source == parent.source
                    && self.parent.source_scope_id == parent.scope_id
                    && snapshot.is_valid()
                    && snapshot.epoch == self.epoch
                    && self.partition.names_a_run(self.epoch.as_deref(), snapshot.coverage.hidden_start.as_deref())
                    && snapshot.database_writable == self.database_writable
                    && snapshot.at == self.original_observed_at
            })
    }

    pub fn is_blocking_focus(&self) -> bool {
        self.is_valid() && self.original.waiting_on_lock == Some(true)
    }

    /// Whether others have a part in its wait: those who have the lock, or those who use up what it needs.
    pub fn has_others_to_ask_about(&self) -> bool {
        let class = self.original.request_wait().and_then(|wait| wait.class);
        self.is_blocking_focus() || self.is_valid() && class.is_some_and(ActivityWaitClass::is_shortage)
    }

    /// Whether the read that finds who waits for whom can start from it.
    pub fn starts_a_chain(&self) -> bool {
        self.has_others_to_ask_about() || self.is_valid() && N::reads_one_as_a_chain(&self.target.engine())
    }

    /// Retained non-empty native wait token of a request that works in its subject, on a qualified local partition.
    pub fn local_request_wait_type(&self) -> Option<&str> {
        if !self.is_valid() {
            return None;
        }
        self.named_local_wait_type()
    }

    pub fn is_valid(&self) -> bool {
        self.parent.is_valid()
            && self.parent.stream == TelemetryStream::ActivityObservations
            && matches!(&self.parent.native_key, NativeRecordIdentity::Activity(key) if *key == self.original.key)
            && self.partition.is_valid_for(&self.target)
            && match (&self.partition, &self.epoch) {
                (SourcePartition::Target, epoch) => epoch.is_some(),
                (partition, Some(epoch)) => {
                    partition.is_qualified() && partition.native_epoch() == Some(epoch.as_str())
                }
                (partition, None) => partition.hidden_part() == Some(MissingIdentity::Epoch),
            }
            && valid_key(&self.source)
            && self.epoch.as_deref().is_none_or(valid_key)
            && self.original_observed_at.len() <= 64
            && canonical_time(&self.original_observed_at).is_ok()
            && self.original.is_valid()
            && N::profile_for_engine(&self.target.engine()).is_some_and(|profile| {
                self.original.has_session_generation_authority_for_profile(profile)
                    && (self.statement_identity.is_some() || N::waits_between_statements(&self.target.engine()))
            })
            && self.original.key.request.is_some()
            && match self.subject() {
                Some(RequestSubject::Database) => self
                    .target
                    .database()
                    .is_some_and(|database| self.original.database_context_is_consistent(&database.database)),
                // Only a database is writable or not.
                Some(RequestSubject::Server) => self.database_writable.is_none(),
                None => false,
            }
            && self.statement_identity.as_ref().is_none_or(NativeIdentity::is_valid)
            && self.original.statement_identity == self.statement_identity
    }

    pub fn key(&self) -> Result<String>
    where
        Self: Serialize,
    {
        focus_key(self, self.is_valid())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ActivityWaitFocus<Row> {
    pub participant: ActivityRequestFocus<Row>,
    pub resource: ObservedWaitResource,
}

impl<Row> ActivityWaitFocus<Row> {
    pub fn participant(&self) -> &ActivityRequestFocus<Row> {
        &self.participant
    }
    pub fn participant_mut(&mut self) -> &mut ActivityRequestFocus<Row> {
        &mut self.participant
    }
}

impl<N: RequestSession, L: ActivityLock> ActivityWaitFocus<RequestPoint<N, L>> {
    pub fn is_valid(&self) -> bool {
        self.participant.is_valid()
            && self.participant.works_in_its_subject()
            && self.resource.is_valid()
            && matches!(self.resource.kind, WaitResourceKind::MemoryPage | WaitResourceKind::PageIo)
            && self
                .participant
                .original
                .wait
                .as_ref()
                .is_some_and(|wait| wait.native_type.is_some() && wait.identified_resources.contains(&self.resource))
    }
    pub fn is_valid_for(&self, subject: &CollectionSubject) -> bool {
        self.is_valid() && self.participant.is_valid_for(subject)
    }
    pub fn matches_capture_scope(&self, source: &impl ActivityFocusSource) -> bool {
        self.is_valid() && self.participant.matches_capture_scope(source)
    }
    pub fn matches_parent(
        &self,
        source: &impl ActivityFocusSource,
        original: &RequestPoint<N, L>,
        reference: &DiagnosticEvidenceRef,
    ) -> bool
    where
        RequestPoint<N, L>: Clone + PartialEq,
    {
        self.is_valid() && self.participant.matches_parent(source, original, reference)
    }
    pub fn key(&self) -> Result<String>
    where
        Self: Serialize,
    {
        focus_key(self, self.is_valid())
    }
}

impl<Row: StatementPayload> StatementPayload for ActivityRequestFocus<Row> {
    fn recorded_text(&self) -> (&'static str, &DefinitionPayload) {
        self.original.recorded_text()
    }
}

impl<N: RequestSession, L: ActivityLock> RecoveryFocus for ActivityRequestFocus<RequestPoint<N, L>> {
    fn original_recovery_request(&self, context: &NativeReadContext) -> Option<RecoveryRequest<'_>> {
        let statement = self.statement_identity.as_ref()?;
        let is_same_run = self.is_valid() && self.request_origin().matches_scope(context);
        is_same_run.then_some(RecoveryRequest {
            parent: &self.parent,
            key: &self.original.key,
            statement,
            observed_at: &self.original_observed_at,
            database_writable: self.database_writable,
        })
    }
}

fn focus_key(focus: &impl Serialize, valid: bool) -> Result<String> {
    if !valid {
        return Err(culprit_model::locate_error!(invalid_page()));
    }
    capture_id(focus)
}

#[cfg(test)]
pub(crate) mod tests;
