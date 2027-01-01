//! Portable activity evidence owned by the originating read.

use culprit_model::{
    ActivityKey, ErrorCode, MeasurementScope, NativeActivityIdentity, ObservationBounds, StateSourceCoverage,
    identity::valid_activity_label as identifier,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Where a captured activity record starts. The record itself says where in it the text is.
pub const ACTIVITY_RECORD_POINTER: &str = "/record/data";
/// The text of the current statement, of the whole batch if the server named no statement, or of what an idle session ran
/// last. A row has only one of them.
pub const ACTIVITY_TEXTS: [&str; 4] = ["statement", "code/content/text", "previous/text", "previous/code/content/text"];

/// The most rows that a server can have for one read of its activity.
pub const MAX_ACTIVITY_NATIVE_ROWS: u32 = 100_001;

/// The most sessions that a poll lists, on every engine. Nobody reads a longer list, and each session in it costs the
/// server, the queue and the archive something. The server still counts those that a poll leaves out.
pub const MOST_SESSIONS: u32 = 1_000;

/// So many of each kind come first if a list of sessions stops at its limit, such as the oldest transactions or the
/// longest statements. Otherwise a crowd that waits for one lock would hide everybody else.
pub const FIRST_OF_EACH_KIND: usize = 50;

/// Source identifier for a native census of active database sessions.
pub const ACTIVITY_SESSIONS_SOURCE: &str = "sessions";

/// Maximum number of original observations in an admitted activity frame.
pub const MAX_ACTIVITY_FRAME_OBSERVATIONS: usize = 10_000;

mod blocking;
mod blocking_focus;
pub use blocking::{
    ListedLocks, LockWait, MAX_ACTIVITY_LOCK_RESOURCES, NativeBlockingOwnerContext, NativeRelationLockEdge,
};
pub use blocking_focus::{ActivityBlockingFocusResult, NativeBlockingRead};
mod chain_answers;
pub use chain_answers::ChainAnswers;
mod chain_reads;
pub use chain_reads::{ChainRead, ChainReads, WorkText};
mod missing_parts;
pub use missing_parts::{AnswerPart, MissingPart, MissingReason};
mod chain;
pub use chain::{
    AskedChain, AskedWait, ChainAnswer, ChainMember, EndedRequest, HeldLock, HeldLockMode, LockTaker, LockedObject,
    MAX_ANSWER_BYTES, MAX_CHAIN_BYTES, MAX_CHAIN_MEMBERS,
};
mod work;
pub use culprit_model::request_code::{CodeContent, CodeIdentity, CodePhase, NameLookup, RequestCode};
pub use work::{RequestWork, WorkKind, WorkName};
mod previous;
pub use previous::PreviousRequest;
mod query_memory;
pub use query_memory::{MemoryQueue, QueryMemory};
mod counted;
pub use counted::{CountedSessions, SessionKind};
mod counters;
pub use counters::{ActivityCounters, RequestResourceCounters};
mod counted_waiters;
pub use counted_waiters::{CountedWaiters, UnnamedWaiters};
mod context;
pub use context::{
    BlockingClosureDescription, BlockingClosureStatus, BlockingContextSelection, MAX_BLOCKING_DEPTH, all_observed,
    bounded_context_for, bounded_context_for_index,
};
mod evidence;
pub use evidence::ActivityEvidence;
mod focus;
#[cfg(test)]
pub(crate) use focus::tests as focused_requests;
pub use focus::{
    ActivityFocusSource, ActivityRequestFocus, ActivityWaitFocus, MAX_QUESTION_TEXT_BYTES, OriginalActivity,
    RequestPoint, RequestSession, RequestSubject, SnapshotSelectionFocus,
};
mod frame;
pub use frame::{ActivityFrameEvidence, ActivityFrameRow, ActivityFrameSource};
mod fitting;
pub use fitting::{FittingRows, fitting_parts, fitting_rows, possible_rows};
mod index;
pub use index::{ActivityFrameEntry, ActivityFrameParticipant, ActivityIndex};
mod run;
pub use run::{RunKey, RunningPart, RunningRequest};
pub mod selection;
mod session;
mod session_progress;
pub use session::{ActivitySessionContext, BareSession, NativeSessionDetails, TransactionLog};
pub use session_progress::SessionProgressContext;
mod wait;
pub use wait::{ActivityLock, ActivityWait};
mod point;
pub use culprit_model::plan::ActivityClient;
pub use point::{ActivityIdentity, ActivityPoint, ActivitySession, SingleEngineSession};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum TransactionWaitOwner {
    Active,
    Prepared,
    Orphaned,
    Recovery,
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum UnknownWaitOwner {
    LatchTransition,
    UntrackedLatch,
    Other,
    /// So many wait that asking for the holder would make everybody else on the server wait too.
    LongQueue,
    /// The same, and this login lacks the right to read what else says it.
    LongQueueAndNoRight,
    /// The server says that it doesn't list locks of this kind, or that this one isn't in its list. Whoever waits for one
    /// looks the same, so all of them are in one case. A read that failed or was cut off doesn't say this.
    NotListed,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ActivityWaitOwner {
    Session { id: String, generation: Option<String> },
    Transaction { native_id: String, owner: TransactionWaitOwner },
    Unknown { native_id: String, reason: UnknownWaitOwner },
}
impl ActivityWaitOwner {
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Session { id, generation } => identifier(id) && generation.as_deref().is_none_or(identifier),
            Self::Transaction { native_id, .. } | Self::Unknown { native_id, .. } => identifier(native_id),
        }
    }
    /// Whether it's a transaction without a session. Nothing runs in it, so it can't wait, and a chain ends with it.
    pub fn has_no_session(&self) -> bool {
        use TransactionWaitOwner::{Orphaned, Prepared, Recovery};
        matches!(self, Self::Transaction { owner: Orphaned | Prepared | Recovery, .. })
    }
    /// A missing generation or the native zero placeholder cannot name a distinct owner.
    pub fn has_causal_identity(&self) -> bool {
        match self {
            Self::Session { generation, .. } => generation.is_some(),
            Self::Transaction { native_id, .. } => native_id != "0",
            Self::Unknown { .. } => false,
        }
    }

    pub fn is_blocker(&self) -> bool {
        !matches!(self, Self::Unknown { .. })
    }
    pub fn session(&self) -> Option<NativeActivityIdentity> {
        match self {
            Self::Session { id, generation: Some(generation) } => {
                Some(NativeActivityIdentity { id: id.clone(), generation: generation.clone() })
            }
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ActivityWaitClass {
    LogRateGovernance,
    /// A native execution-memory grant wait, distinct from compilation admission and allocator contention.
    ExecutionGrant,
    /// A native optimizer admission wait. It identifies an affected request, not a memory holder.
    CompilationAdmission,
    /// A source-native Subtrans cache/buffer wait, not proof of a SAVEPOINT workload.
    SubtransactionMetadata,
    /// A source-native MultiXact cache/generation/truncation wait, without an attributed row locker.
    MultiTransactionMetadata,
    /// Native THREADPOOL wait: affected work waiting to acquire a worker.
    WorkerQueue,
    /// The request waits because its own statement asks for that, such as a job that pauses between two rounds.
    OwnPause,
}

impl ActivityWaitClass {
    /// A native classification is required. An absent class or generic lock never selects a metadata read.
    pub const fn is_transaction_metadata(self) -> bool {
        matches!(self, Self::SubtransactionMetadata | Self::MultiTransactionMetadata)
    }

    /// Whether requests wait for it because there isn't enough for all of them. Those who have it are then worth a question.
    pub const fn is_shortage(self) -> bool {
        match self {
            Self::LogRateGovernance | Self::ExecutionGrant | Self::CompilationAdmission | Self::WorkerQueue => true,
            Self::SubtransactionMetadata | Self::MultiTransactionMetadata | Self::OwnPause => false,
        }
    }
}

/// Unknown blocking evidence cannot clear an incident previously established for the same request.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ActivityBlockingStatus {
    Known,
    Unknown,
    /// It waits for a lock on the same part of an object as others, and all of those wait for the one that it is said to
    /// wait for. The server didn't name the blocker of this request itself.
    Concluded,
    /// The server lists the lock of the one that it is said to wait for, but not whether that lock is in the way. Nobody
    /// else in the list can be. Somebody can be missing there, for example if the server started to list locks only after
    /// that one was taken.
    OnlyCandidate,
}
impl ActivityBlockingStatus {
    /// Whether the read says whom the request waits for although the server didn't.
    pub const fn is_concluded(self) -> bool {
        match self {
            Self::Concluded | Self::OnlyCandidate => true,
            Self::Known | Self::Unknown => false,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ActivityCondition {
    LongRunning,
    Blocked,
    IdleBlocker,
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ActivityProgress {
    FirstObservation,
    ChangedCounters,
    NoObservedCounterChange,
    Unknown,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct BlockingObservation {
    pub waiter: ActivityKey,
    pub owner: ActivityWaitOwner,
    pub owner_observed: bool,
}
impl BlockingObservation {
    pub fn identified_owner_of(&self, waiter: &ActivityKey) -> Option<&ActivityWaitOwner> {
        (&self.waiter == waiter
            && !self.reports_waiter_session_id()
            && self.owner.has_causal_identity()
            && (!matches!(self.owner, ActivityWaitOwner::Session { .. }) || self.owner_observed))
            .then_some(&self.owner)
    }

    /// Equality of reported session tokens cannot establish which request owns a lock, even when both session
    /// generations agree. Keep the native relationship without manufacturing a cross-request owner.
    pub fn reports_waiter_session_id(&self) -> bool {
        matches!(&self.owner, ActivityWaitOwner::Session { id, .. } if *id == self.waiter.session.id)
    }
    pub fn is_valid(&self) -> bool {
        self.waiter.is_valid()
            && self.waiter.request.is_some()
            && self.owner.is_valid()
            && self.owner.is_blocker()
            && (!self.owner_observed || self.owner.session().is_some())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum ActivityDetailStatus {
    NotNeeded,
    Collected,
    Unavailable { code: ErrorCode },
}
/// The native root predicate defines what a complete point observation can establish. It is not a claim about
/// every session, parallel task or distributed component associated with the database.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ActivityPopulation {
    InitialQueriesInCurrentDatabase,
    ClientBackends,
    ActiveRequestsOpenTransactionsAndBlockers,
    UserSessionsCurrentRequestsAndBlockers,
    DefaultDatabaseConnections,
    NodeClientBackendsAndConnectionWorkers,
}

impl ActivityPopulation {
    /// A native restart, change of root predicate or measurement boundary starts a different population.
    pub fn receipt_identity<'a>(
        self,
        epoch: &'a Option<String>,
        scope: MeasurementScope,
        identity: &'a impl Serialize,
    ) -> impl Serialize + 'a {
        (epoch, self, scope, identity)
    }

    /// Whether a session ID means one session at a time, so that two generations of it in one poll are a mistake. In a list of
    /// queries each query counts as a session of its own, and all those of one user have the name of that user as their ID.
    pub(crate) fn names_each_session(self) -> bool {
        match self {
            Self::InitialQueriesInCurrentDatabase => false,
            Self::ClientBackends
            | Self::ActiveRequestsOpenTransactionsAndBlockers
            | Self::UserSessionsCurrentRequestsAndBlockers
            | Self::DefaultDatabaseConnections
            | Self::NodeClientBackendsAndConnectionWorkers => true,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ActivitySnapshotDescription {
    pub epoch: Option<String>,
    /// Observed connected database updateability, not login/session permissions or requested routing intent.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub database_writable: Option<bool>,
    pub observed_from: String,
    pub observed_until: String,
    pub at: String,
    pub scope: MeasurementScope,
    pub population: ActivityPopulation,
    /// How many rows the server had. A read that stops at its limit has fewer of them, and says at least one more than
    /// it has if the server didn't count them.
    pub native_rows: u32,
    pub observations: u32,
    /// How many of the server's rows there were of each kind.
    #[serde(default, skip_serializing_if = "CountedSessions::is_empty")]
    #[ts(as = "Option<CountedSessions>", optional)]
    pub counted: CountedSessions,
    pub coverage: StateSourceCoverage,
}
impl ActivitySnapshotDescription {
    /// How many of the server's rows a read has that stopped at its limit, and how many there were.
    pub fn cut_off(&self) -> Option<(u32, u32)> {
        let limited = self.coverage.stopped == Some(crate::CollectionStop::RowLimit);
        (limited && self.observations < self.native_rows).then_some((self.observations, self.native_rows))
    }

    /// A snapshot must carry the declared source, a consistent partition and an ordered native clock.
    /// Receipt authentication belongs to the reader of the original capture.
    pub fn read_context(source: &impl ActivityFocusSource) -> culprit_model::Result<crate::NativeReadContext> {
        let snapshot = source.activity_snapshot().ok_or_else(crate::invalid_page)?;
        if !snapshot.is_valid() {
            return Err(crate::invalid_page());
        }
        snapshot.bind_context(source)
    }

    /// The frame validates its header before applying source-specific admission errors.
    fn bind_context(&self, source: &impl ActivityFocusSource) -> culprit_model::Result<crate::NativeReadContext> {
        if self.coverage.source != source.source_name() || !source.partition_is_consistent() {
            return Err(crate::invalid_page());
        }
        let context = self.context(source);
        context.is_valid().then_some(context).ok_or_else(crate::invalid_page)
    }

    // Focused blocking validates the source partition itself. It must not re-enter partition validation.
    fn context(&self, source: &impl ActivityFocusSource) -> crate::NativeReadContext {
        let (target, partition) = source.target_partition();
        crate::NativeReadContext {
            target: target.clone(),
            partition: partition.clone(),
            observed_from: self.observed_from.clone(),
            observed_until: self.observed_until.clone(),
            database_writable: self.database_writable,
        }
    }

    /// When the server that was polled started, if it said it.
    pub fn server_started_at(&self) -> Option<&culprit_model::UtcInstant> {
        crate::snapshot::started_before(&self.coverage, &self.at)
    }

    /// Whether nothing but its limit kept this read from every session.
    fn lacks_only_the_rest(&self) -> bool {
        self.cut_off().is_some() && self.coverage.error_code.is_none()
    }

    /// Whether the read can show that somebody is gone. What it stopped before may be only sessions of another kind.
    pub fn can_show_absence(&self) -> bool {
        self.coverage.fully_observed() || self.lacks_only_the_rest() && !self.counted.is_empty()
    }

    /// Whether a read that stopped at its limit still has every session of `kind`. `listed` counts those that it has.
    fn has_all_before_its_limit(&self, kind: SessionKind, listed: impl Fn(SessionKind) -> usize) -> bool {
        self.lacks_only_the_rest() && self.counted.are_all_listed(kind, listed)
    }

    pub fn is_valid(&self) -> bool {
        self.epoch.as_deref().is_none_or(identifier)
            && (self.epoch.is_some() || self.coverage.hidden_start.is_some() || !self.coverage.complete_scope)
            && (self.epoch.is_none() || self.coverage.hidden_start.is_none())
            && ObservationBounds::new(&self.observed_from, &self.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.at))
            && self.coverage.is_valid()
            && self.coverage.records == self.observations
            && self.counted.is_valid_for(self.native_rows)
            && (!self.coverage.complete_scope || self.observations == self.native_rows)
            && (!self.coverage.complete_scope
                || matches!(
                    self.scope,
                    MeasurementScope::Database
                        | MeasurementScope::Server
                        | MeasurementScope::Node
                        | MeasurementScope::Cluster
                ))
            && self.observations <= self.native_rows
            && self.native_rows <= MAX_ACTIVITY_NATIVE_ROWS
    }
}

/// One source observation between two native clocks, before constructing the host's record envelope.
pub struct ActivityFrame<Row> {
    pub context: crate::NativeReadContext,
    pub snapshot: ActivitySnapshotDescription,
    pub rows: Vec<Row>,
}

/// Current acquired Activity metadata may refuse inspection; missing metadata supplies no new qualification.
/// Providers cannot inject this presentation decision, and displayed IDs never replace an exact native row.
pub fn qualify_live_in<N: RequestSession, L: ActivityLock, Source>(
    sessions: &mut [crate::Session],
    frame: Option<&ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>>,
    engine: culprit_model::Engine,
) {
    let profile = engine.spec();
    let displayed = sessions.iter().fold(std::collections::BTreeMap::new(), |mut counts, row| {
        *counts.entry(row.id.clone()).or_insert(0usize) += 1;
        counts
    });
    for session in sessions {
        session.progress_eligible = frame.map(|frame| {
            session.activity_key.as_ref().and_then(|key| frame.row(key)).is_some_and(|row| {
                let row = row.observation;
                let native_session = &row.key.session;
                frame.has_session_generation_authority(native_session)
                    && !row.idle
                    && row.key.request.is_some()
                    && profile.live_session_id(&native_session.id, &native_session.generation) == session.id
                    && frame.session_rows(native_session).count() == 1
                    && displayed.get(&session.id) == Some(&1)
            })
        });
        if session.action_target.as_ref().is_some_and(|target| {
            frame.is_some_and(|frame| frame.session_generation_is_disqualified(&target.activity.session))
        }) {
            session.action_target = None;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::CollectionStop;
    use crate::collector_fleet::ActivityPolicy;
    use culprit_model::coverage::{HiddenStart, UnplacedAnswer};

    #[test]
    fn activity_frame_requires_a_current_clock_and_complete_native_population() {
        let mut frame = ActivitySnapshotDescription {
            epoch: Some("generation".into()),
            database_writable: Some(true),
            observed_from: "2026-03-04T12:00:00Z".into(),
            observed_until: "2026-03-04T12:01:00Z".into(),
            at: "2026-03-04T12:00:15Z".into(),
            scope: MeasurementScope::Database,
            population: ActivityPopulation::DefaultDatabaseConnections,
            native_rows: 2,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::observed("activity".into(), 1, false),
        };
        assert!(frame.is_valid());
        frame.coverage = StateSourceCoverage::observed("activity".into(), 1, true);
        assert!(!frame.is_valid());
        frame.native_rows = 1;
        assert!(frame.is_valid());
        frame.at = "2026-03-04T12:01:01Z".into();
        assert!(!frame.is_valid());
    }

    pub(crate) fn description(records: u32, complete: bool) -> ActivitySnapshotDescription {
        ActivitySnapshotDescription {
            database_writable: None,
            epoch: Some("native-process-epoch".into()),
            observed_from: "2020-01-01T06:00:00Z".into(),
            at: "2020-01-01T06:00:00.100000Z".into(),
            observed_until: "2020-01-01T06:00:00.200000Z".into(),
            scope: culprit_model::MeasurementScope::Database,
            population: ActivityPopulation::ClientBackends,
            native_rows: records,
            counted: Default::default(),
            observations: records,
            coverage: StateSourceCoverage::observed("activity".into(), records, complete),
        }
    }

    #[test]
    fn a_fully_read_prefix_keeps_positive_partial_coverage_without_absence_authority() {
        let mut prefix = description(2, false);
        prefix.native_rows = 3;
        prefix.coverage.stopped = Some(CollectionStop::RowLimit);
        assert!(prefix.is_valid());
        assert_eq!(prefix.cut_off(), Some((2, 3)));
        assert_eq!(description(2, true).cut_off(), None);
        assert_eq!(prefix.coverage.state, culprit_model::coverage::SourceState::Partial);
        assert!(!prefix.coverage.complete_scope);
        let encoded = serde_json::to_string(&prefix).unwrap();
        assert_eq!(serde_json::from_str::<ActivitySnapshotDescription>(&encoded).unwrap(), prefix);
        let mut hidden = description(0, false);
        hidden.native_rows = 1;
        hidden.coverage.error_code = Some(culprit_model::error::ErrorCode::PermissionDenied);
        assert!(hidden.is_valid(), "a hidden actor is not a measured empty population");
        let mut unqualified = description(1, false);
        unqualified.epoch = None;
        assert!(unqualified.is_valid(), "positive native actors can remain unowned");
        unqualified.coverage = StateSourceCoverage::collected("activity".into(), 1);
        assert!(!unqualified.is_valid(), "an unknown epoch cannot authorize absence");
    }

    /// A login without the right to see the start still gets the whole list. A poll with both would have two answers.
    #[test]
    fn a_whole_poll_says_when_its_server_started_or_that_the_server_hides_it() {
        let answer = UnplacedAnswer::new("started_at", None).needs("SEE THE START");
        let known = description(2, true);
        let mut hidden = ActivitySnapshotDescription { epoch: None, ..known.clone() };
        assert!(known.is_valid() && !hidden.is_valid(), "nobody says which run of the server has these sessions");
        hidden.coverage.hidden_start = Some(Box::new(HiddenStart { answer, ran_since: None }));
        assert!(hidden.is_valid());
        assert!(
            !ActivitySnapshotDescription { epoch: known.epoch, ..hidden }.is_valid(),
            "it can't be hidden and known"
        );
    }

    #[test]
    fn a_poll_that_was_cut_off_has_all_of_a_kind_if_the_server_counted_no_more() {
        let mut poll = description(500, false);
        poll.native_rows = 700;
        poll.coverage.stopped = Some(CollectionStop::RowLimit);
        assert!(!poll.can_show_absence(), "a server that counted nobody says nothing");
        poll.counted.waiting = Some(5);
        assert!(poll.is_valid() && poll.can_show_absence());
        let has_all = |poll: &ActivitySnapshotDescription, seen: usize| {
            poll.has_all_before_its_limit(SessionKind::WaitsForLock, |_| seen)
        };
        assert!(has_all(&poll, 5) && !has_all(&poll, 4));
        let mut refused = poll.clone();
        refused.coverage.error_code = Some(culprit_model::error::ErrorCode::PermissionDenied);
        assert!(!refused.can_show_absence() && !has_all(&refused, 5), "it can't see everybody that it counts");
        let mut stopped = poll.clone();
        stopped.coverage.stopped = Some(CollectionStop::TimedOut);
        assert!(!stopped.can_show_absence() && !has_all(&stopped, 5));
        poll.counted.waiting = Some(701);
        assert!(!poll.is_valid(), "more than there are");
    }

    #[test]
    fn baseline_clocks_counts_and_source_state_are_validated_as_one_contract() {
        let original = description(1, true);
        for field in ["observed_from", "observed_until", "at", "observations", "native_rows", "coverage"] {
            let mut value = serde_json::to_value(&original).unwrap();
            value[field] = match field {
                "observed_from" => serde_json::json!("2020-01-01T07:00:00Z"),
                "observed_until" => serde_json::json!("2020-01-01T05:00:00Z"),
                "at" => serde_json::json!("not-a-clock"),
                "observations" => serde_json::json!(0),
                "native_rows" => serde_json::json!(0),
                "coverage" => {
                    serde_json::json!({"source":"activity","state":"partial","records":1,"complete_scope":true,"error_code":null,"stopped":null})
                }
                _ => unreachable!(),
            };
            assert!(!serde_json::from_value::<ActivitySnapshotDescription>(value).unwrap().is_valid(), "{field}");
        }
        let mut old_shape = serde_json::to_value(original).unwrap();
        old_shape["policy"] = serde_json::to_value(ActivityPolicy::default()).unwrap();
        assert!(serde_json::from_value::<ActivitySnapshotDescription>(old_shape).is_err());
    }
}
