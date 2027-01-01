//! Fair, serial source admission. A completed read schedules future work from completion, never from missed ticks.

use culprit_model::{CaptureIdentity, ErrorCode, Result, error_detail::CollectionStop, locate_error, plan::digest};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DatasetFields, DiagnosticCaptureRef, PoolRest, RestReason, SourceWorkState,
    collector_fleet::{self, MAX_TARGET_SCHEDULES},
};
use culprit_protocol::{
    read_metrics::ReadCost,
    recipes::{ReadUse, WhenBusy},
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
mod cadence;
mod catalog;
mod checkpoint;
mod deadlines;
mod early_retry;
mod expiring;
mod focus;
mod moment;
mod poll_gaps;
mod pressure;
mod restore;
mod silent;
use super::admission_state::{
    Delay, FocusFamilyMutation, FocusFamilyState, FocusMutation, FocusState, FocusStatus, FocusedJob, IntentIdentity,
    JobState, LiveRequest, MAX_FOCUSED_FAMILIES, MAX_FOCUSED_JOBS, MAX_SCHEDULE_FAMILIES, MAX_SCHEDULED_JOBS,
    MIN_RESOURCE_GAP_SECONDS, NextBatch, QuestionTurn, ResourceState, ScheduleClock, ScheduleState, ScheduleUpdate,
    WorkKey, focus_family_key, state_failed, valid_attempt, valid_wall,
};
pub(super) use cadence::ScheduleClass;
pub(super) use checkpoint::native_reservation;
use deadlines::{LastReads, PeriodicDeadlines, Rank};
pub use focus::{FocusEnrollment, FocusedRuntimeState, Work, focused_job};
use focus::{FocusFamilyAdmission, FocusedAdmission};
use moment::Moment;
use pressure::Pressure;
pub use pressure::{LoadCheck, RefusedBy};
pub use silent::PoolSilence;
use silent::{AskedDatabase, SilentDatabases};

pub(super) type FleetInventory<N> = collector_fleet::FleetInventory<DatasetFields<N>>;
pub(super) type FleetTarget<N> = collector_fleet::FleetTarget<DatasetFields<N>>;
pub(super) type FleetSchedule<N> = collector_fleet::FleetSchedule<DatasetFields<N>>;
pub(super) type ScheduledCollection<N> = collector_fleet::ScheduledCollection<DatasetFields<N>>;

pub const RESOURCE_GAP: Duration = Duration::from_secs(MIN_RESOURCE_GAP_SECONDS as u64);
/// Worst admitted native lifetime plus the existing resource cooldown. This is a scheduling bound, not cost proof.
pub fn minimum_collection_slot(budget: &CollectionBudget) -> Duration {
    native_reservation(budget) + RESOURCE_GAP
}
const MAX_FAILURE_DELAY: Duration = Duration::from_secs(900);
/// A slow durability write must not let native work start after its saved crash reservation has aged out.
pub use culprit_collector::capture::SOURCE_ADMISSION_START_WINDOW as ADMISSION_START_WINDOW;

#[derive(Clone)]
/// One configured read of a target. `N` names the datasets only that engine has.
pub struct Job<N> {
    pub target: String,
    pub connection: String,
    pub subject: CollectionSubject,
    pub resource: String,
    pub schedule: FleetSchedule<N>,
    pub key: String,
    pub lane: HistoryLane,
    family: String,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HistoryLane {
    Current,
    Backfill,
}
#[derive(Clone)]
struct ScheduledJob<N> {
    job: Job<N>,
    due: Duration,
    /// How long it had been due already when this run began. Its next renewal ends that.
    late_by: Duration,
    /// Like readiness, the first attempt is local to this run. Durable attempts still own backoff.
    awaiting_first_attempt: bool,
    /// A failed batch is still the next one.
    continuation: Option<NextBatch>,
    protected_deadline: Duration,
    attempts: u32,
    failures: u32,
    /// How much sooner than usual this read comes back after a failure. Zero for any other wait.
    early_by: Duration,
    turn: u64,
    /// When it last started in this run, how long it held the slot at most, and whether that includes a complete read.
    /// The batches of one hour of query history take very different times.
    last_start: Option<Duration>,
    /// When it was last refused in this run because a load was too high.
    refused_at: Duration,
    /// When it was last refused in this run although it went out past such a load, or gave up its turn to do so.
    turned_away_at: Option<Duration>,
    longest: Duration,
    is_measured: bool,
    /// How long its last complete read held the slot. The next run begins with that.
    took: Option<Duration>,
    /// How many of its last admissions in a row expired before it could start.
    expired: u32,
    has_load_check: bool,
    /// Whose load its source has looked at in this run. Nothing before its first answer.
    looks: pressure::Looks,
    /// It goes out before it is due or before its rest is over, because others wait for what it measures.
    measures: bool,
    /// What it adds to. Not saved, because the engine of this run says it.
    uses: ReadUse,
    /// When its source drops the oldest data that nobody has read yet, as far as that is known.
    loses_at: Option<Duration>,
}
pub enum Outcome {
    Complete,
    /// Complete, and the list of what a schema has is so long that it's read only once a day.
    LargeList,
    More,
    /// No source progress. Keep the existing backoff without charging a new failure.
    NotReady,
    /// One verified portion of a single interval committed. The next batch is not a new observation.
    ContinueBatch(NextBatch),
    /// The server refused this read. Every read like it is refused until somebody changes that.
    ReadUnavailable,
    /// The server answered that it doesn't have what this read asks for. Nobody asks again before it starts anew.
    NotOffered,
    /// The read has ended, and what failed is its own: its page, its size or its reach. Its next try may work.
    ReadFailed,
    /// The read was canceled before any native work, or it was clear without the server that it can't be answered, for
    /// example because the saved connection can't be used. Only this job owes a retry.
    NotStarted,
    /// The collector wasn't ready to start the read in time, so it sent nothing and nobody owes a rest. The next try
    /// comes at once and gets an admission of its own. The next ones wait for a minute and then longer each time, but not
    /// longer than the period, because a collector that is never ready in time would do nothing else.
    AdmissionExpired,
    /// The outbox was full, so nothing was attempted. The job keeps its turn and its source owes no rest.
    NoRoom,
    /// The read has ended, and it doesn't show whether it or its server was the reason. After a poll the whole pool
    /// waits. Any other read asks for much more than a poll does, so the polls go on: a poll is short, and the first
    /// one that ends this way too lets the pool wait after all.
    ReadStopped,
    /// The read has ended, and its database gave no answer. The module `silent` says who rests then.
    Unanswered,
    /// The same, because the time of the read was over and the server has stopped it. A poll is soon tried again.
    OutOfTime,
    /// The database gave no answer, because its server didn't even accept a connection, so it was sent nothing.
    NoConnection,
    /// The server said that this database can't be used now, which concerns no other one.
    DatabaseUnavailable,
    /// The read may still run, or this machine can't keep the next one. Everything in its pool waits.
    Failed,
    /// Part of the source's history was gone before it was read. The next window is past it, so this is progress.
    /// `resume` asks for what survives soon.
    Expired {
        resume: bool,
    },
    /// The source refused the read because a load was too high. The read stays due and waits only for that load.
    Pressure,
    Skipped {
        more: bool,
    },
    FocusedComplete {
        result: DiagnosticCaptureRef,
    },
    /// With [`FocusRetry::Withheld`] nothing was asked, so only the question waits.
    FocusedRetry {
        reason: FocusRetry,
        attempt: Option<CaptureIdentity>,
        source_work: SourceWorkState,
    },
}
#[derive(Clone, Copy)]
pub enum FocusRetry {
    More,
    NotStarted,
    /// [`Outcome::AdmissionExpired`].
    AdmissionExpired,
    NoRoom,
    Withheld,
    /// [`Outcome::ReadUnavailable`] or [`Outcome::ReadFailed`].
    LocalFailure,
    /// [`Outcome::ReadStopped`].
    Stopped,
    /// [`Outcome::Unanswered`] or [`Outcome::OutOfTime`].
    Unanswered,
    NoConnection,
    DatabaseUnavailable,
    Failed,
    Pressure,
}
#[derive(Clone, Copy)]
enum OutcomeKind {
    Complete,
    Withheld,
    NotReady,
    NotStarted,
    AdmissionExpired,
    NoRoom,
    /// Only the read itself failed, which says nothing about the pool.
    LocalFailure,
    Stopped,
    Unanswered,
    DatabaseUnavailable,
    Failed,
    Pressure,
    Skipped {
        more: bool,
    },
}
impl OutcomeKind {
    /// Nothing was sent, so there is nothing to rest from.
    fn sent_nothing(self) -> bool {
        matches!(self, Self::NotStarted | Self::AdmissionExpired | Self::NoRoom | Self::Withheld)
    }
    /// Without a login nothing speaks against the read itself. It stays due at its usual pace, and only what the module
    /// `silent` says holds it back.
    fn failures_after(self, had_login: bool, previous: u32) -> Result<u32> {
        match self {
            _ if !had_login => Ok(1),
            Self::Failed
            | Self::Stopped
            | Self::Unanswered
            | Self::DatabaseUnavailable
            | Self::NotStarted
            | Self::LocalFailure => previous.checked_add(1).ok_or_else(|| locate_error!(state_failed())),
            Self::NotReady | Self::NoRoom | Self::Withheld | Self::AdmissionExpired | Self::Pressure => Ok(previous),
            Self::Complete | Self::Skipped { .. } => Ok(0),
        }
    }
}
impl Outcome {
    fn had_login(&self) -> bool {
        !matches!(self, Self::NoConnection | Self::FocusedRetry { reason: FocusRetry::NoConnection, .. })
    }
    /// Nothing was sent, so this says nothing about the server.
    pub fn sent_nothing(&self) -> bool {
        self.kind().sent_nothing()
    }
    /// Nothing shows that the server was there. One that refused the read or was too busy for it did answer.
    pub fn got_no_answer(&self) -> bool {
        use OutcomeKind::*;
        matches!(self.kind(), Failed | Stopped | Unanswered | DatabaseUnavailable)
    }
    /// Whether an unfinished read concerns only itself, or the server that its whole pool shares. A new kind of stop
    /// doesn't compile until it is decided here. A read that may still run always concerns the server.
    pub fn after_stop(stopped: CollectionStop, code: Option<ErrorCode>, source_work: Option<SourceWorkState>) -> Self {
        let (never_ran, may_still_run) = match source_work {
            Some(SourceWorkState::NotStarted) => (true, false),
            Some(SourceWorkState::Quiescent) => (false, false),
            Some(SourceWorkState::Active | SourceWorkState::Unconfirmed) | None => (false, true),
        };
        match stopped {
            CollectionStop::Pressure | CollectionStop::PressureUnavailable => Self::Pressure,
            _ if may_still_run => Self::Failed,
            CollectionStop::AdmissionExpired => Self::AdmissionExpired,
            CollectionStop::TimedOut | CollectionStop::Cancelled if never_ran => Self::NotStarted,
            CollectionStop::SourceNotReady | CollectionStop::ClockMovedBack => Self::NotReady,
            // The server answered. The answer can't be used, is larger than its budget or lacks a part.
            CollectionStop::InvalidPage
            | CollectionStop::PageLimit
            | CollectionStop::QueryLimit
            | CollectionStop::ByteLimit
            | CollectionStop::RowLimit
            | CollectionStop::AfterSlowPart
            | CollectionStop::MissingDefinitions
            | CollectionStop::RetentionGap => Self::ReadFailed,
            // The saved connection is wrong, or it is known without its server that the read can't be answered there.
            CollectionStop::SourceUnavailable
                if never_ran
                    && matches!(
                        code,
                        Some(ErrorCode::InvalidInput | ErrorCode::Unsupported | ErrorCode::PermissionDenied)
                    ) =>
            {
                Self::NotStarted
            }
            CollectionStop::SourceUnavailable => Self::after_error(code),
            CollectionStop::DatabaseUnavailable => Self::DatabaseUnavailable,
            CollectionStop::TimedOut => Self::OutOfTime,
            CollectionStop::NoConnection => Self::NoConnection,
            // The server may be another one by now, or somebody has just changed a table.
            CollectionStop::SourceChanged => Self::ReadStopped,
            CollectionStop::Cancelled
            | CollectionStop::CancellationUnconfirmed
            | CollectionStop::Pending
            | CollectionStop::StorageFailed => Self::Failed,
        }
    }

    fn after_error(code: Option<ErrorCode>) -> Self {
        match code {
            Some(
                ErrorCode::Unsupported | ErrorCode::PermissionDenied | ErrorCode::AuthFailed | ErrorCode::NotFound,
            ) => Self::ReadUnavailable,
            Some(ErrorCode::ConnectionFailed | ErrorCode::Timeout) => Self::Unanswered,
            // A server without memory or connections says no more than that the query failed.
            Some(
                ErrorCode::QueryFailed
                | ErrorCode::Internal
                | ErrorCode::InvalidInput
                | ErrorCode::ConfirmationRequired,
            )
            | None => Self::ReadStopped,
        }
    }

    fn kind(&self) -> OutcomeKind {
        match self {
            Self::Complete
            | Self::LargeList
            | Self::More
            | Self::ContinueBatch(_)
            | Self::NotOffered
            | Self::Expired { .. }
            | Self::FocusedComplete { .. } => OutcomeKind::Complete,
            Self::NotReady | Self::FocusedRetry { reason: FocusRetry::More, .. } => OutcomeKind::NotReady,
            Self::ReadUnavailable | Self::ReadFailed | Self::FocusedRetry { reason: FocusRetry::LocalFailure, .. } => {
                OutcomeKind::LocalFailure
            }
            Self::NotStarted | Self::FocusedRetry { reason: FocusRetry::NotStarted, .. } => OutcomeKind::NotStarted,
            Self::AdmissionExpired | Self::FocusedRetry { reason: FocusRetry::AdmissionExpired, .. } => {
                OutcomeKind::AdmissionExpired
            }
            Self::NoRoom | Self::FocusedRetry { reason: FocusRetry::NoRoom, .. } => OutcomeKind::NoRoom,
            Self::FocusedRetry { reason: FocusRetry::Withheld, .. } => OutcomeKind::Withheld,
            Self::ReadStopped | Self::FocusedRetry { reason: FocusRetry::Stopped, .. } => OutcomeKind::Stopped,
            Self::Unanswered
            | Self::OutOfTime
            | Self::NoConnection
            | Self::FocusedRetry { reason: FocusRetry::Unanswered | FocusRetry::NoConnection, .. } => {
                OutcomeKind::Unanswered
            }
            Self::DatabaseUnavailable | Self::FocusedRetry { reason: FocusRetry::DatabaseUnavailable, .. } => {
                OutcomeKind::DatabaseUnavailable
            }
            Self::Failed | Self::FocusedRetry { reason: FocusRetry::Failed, .. } => OutcomeKind::Failed,
            Self::Pressure | Self::FocusedRetry { reason: FocusRetry::Pressure, .. } => OutcomeKind::Pressure,
            Self::Skipped { more } => OutcomeKind::Skipped { more: *more },
        }
    }
}
#[derive(Clone, Default)]
struct ResourceAdmission {
    allowance: cadence::PoolAllowance,
    due: Duration,
    batch_due: Duration,
    /// What it rests for until `batch_due`.
    batch_reason: RestReason,
    focus_due: Duration,
    poll_due: Duration,
    /// The rest after the last question. No other one puts it off. Not saved: after a restart, it's all of `batch_due`.
    question_rests_until: Duration,
    /// No early retry of a failed read starts before.
    retry_due: Duration,
    pressure: Pressure,
    attempts: u64,
    max_reservation: Duration,
    last_reads: LastReads,
    /// Resume the rotation independently of incident and family retirement.
    last_question: Option<QuestionTurn>,
    /// Whether it was at its limit for the last question, and no other read but polls has had a turn since. Not saved.
    refused_question: bool,
}
/// A read that could start now, if there is room for it.
pub enum Due<'a, N> {
    Scheduled(&'a FleetSchedule<N>),
    Focused(&'a FocusedJob),
}
struct Admission {
    key: WorkKey,
    /// How long only its pool's rest kept it from starting.
    rested: Option<PoolRest>,
    /// What was left of that rest at its start. The pool rests for as long after it, on top of what it asks for itself.
    postponed: Duration,
    /// Since when it could have started.
    ready: Duration,
    started: Duration,
    waiting_focus: Option<Duration>,
    when_busy: WhenBusy,
}
/// Which server answered, as far as that decides what it offers. It gets another edition or version only with another
/// start, but a copy can become the primary while it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnsweredBy {
    pub started: Option<String>,
    pub writable: Option<bool>,
}
pub struct Scheduler<N> {
    jobs: Vec<ScheduledJob<N>>,
    routes: BTreeMap<String, Route>,
    focused: BTreeMap<String, FocusedAdmission>,
    focused_families: BTreeMap<String, FocusFamilyAdmission>,
    resources: BTreeMap<String, ResourceAdmission>,
    /// Resources where an earlier read may still run. They start nothing, and no other resource waits for them.
    held: BTreeSet<String>,
    /// Targets that aren't what their progress belongs to. Each waits alone.
    held_targets: BTreeSet<String>,
    /// What its server doesn't offer. Not saved, so every run of the collector asks once.
    not_offered: BTreeSet<String>,
    /// What each job last heard of its server.
    answered_by: BTreeMap<String, AnsweredBy>,
    silent: SilentDatabases,
    families: BTreeMap<String, Duration>,
    /// When a kind of question last had an answer about a statement in this run, by the family of the question.
    statements: BTreeMap<(String, String), Duration>,
    /// How long each kind of question held the slot at most in this run, by its recipe.
    questions: BTreeMap<String, Duration>,
    /// What each kind of question adds to, by its recipe. The engine of this run says it.
    question_uses: BTreeMap<String, ReadUse>,
    /// Whose load the source of each kind of question has looked at in this run, by its database and its recipe.
    question_looks: BTreeMap<(String, String), pressure::Looks>,
    /// When each database was last asked in this run what a lock wait can't wait for.
    asked_before_polls: BTreeMap<String, Duration>,
    /// When other work has to be over for a read that starts although a poll could be too late. The last look ahead says it.
    other_work_ends: Option<Duration>,
    sequence: u64,
    active: Option<Admission>,
    completed: Option<WorkKey>,
    clock: Option<ScheduleClock>,
}
struct Completion<N> {
    job: ScheduledJob<N>,
    resource: ResourceAdmission,
    family_due: Option<Duration>,
}
#[derive(Clone)]
struct Route {
    connection: String,
    subject: CollectionSubject,
    resource: String,
}
impl<N: Clone + Eq> Scheduler<N> {
    pub fn new(inventory: &FleetInventory<N>, shard: &str) -> Result<Self> {
        inventory.validate(shard)?;
        let targets: Vec<_> = inventory.targets.iter().filter(|target| target.shard == shard).collect();
        let routes: BTreeMap<_, _> = targets
            .iter()
            .map(|target| {
                (
                    target.id.clone(),
                    Route {
                        connection: target.connection.clone(),
                        subject: target.subject.clone(),
                        resource: target.admission_group.clone(),
                    },
                )
            })
            .collect();
        let silent = SilentDatabases::of(routes.values());
        let mut jobs = Vec::new();
        // Interleave targets before taking their second source, so catalog-heavy databases cannot monopolize a turn.
        for index in 0..MAX_TARGET_SCHEDULES {
            for target in &targets {
                if let Some(schedule) = target.schedules.get(index) {
                    let lanes = if matches!(schedule.collection, ScheduledCollection::QueryHistory {lookback_seconds,reconcile_seconds} if lookback_seconds>reconcile_seconds)
                    {
                        &[HistoryLane::Current, HistoryLane::Backfill][..]
                    } else {
                        &[HistoryLane::Current][..]
                    };
                    for lane in lanes {
                        let key = digest(
                            &serde_json::to_vec(&(&target.id, &schedule.id, *lane == HistoryLane::Backfill))
                                .map_err(|_| locate_error!(state_failed()))?,
                        );
                        let job = Job {
                            target: target.id.clone(),
                            connection: target.connection.clone(),
                            subject: target.subject.clone(),
                            resource: target.admission_group.clone(),
                            schedule: schedule.clone(),
                            key,
                            lane: *lane,
                            family: digest(
                                &serde_json::to_vec(&(&target.id, &schedule.id))
                                    .map_err(|_| locate_error!(state_failed()))?,
                            ),
                        };
                        let due = jitter(&job, 0);
                        let turn = jobs.len() as u64;
                        let protected_deadline = catalog::deadline(&job.schedule, due)?;
                        let has_load_check = ScheduledJob::may_have_load_check(&job.schedule.collection);
                        jobs.push(ScheduledJob {
                            job,
                            due,
                            late_by: Duration::ZERO,
                            awaiting_first_attempt: true,
                            continuation: None,
                            protected_deadline,
                            attempts: 0,
                            failures: 0,
                            early_by: Duration::ZERO,
                            turn,
                            last_start: None,
                            refused_at: Duration::ZERO,
                            turned_away_at: None,
                            longest: Duration::ZERO,
                            is_measured: false,
                            took: None,
                            expired: 0,
                            has_load_check,
                            looks: pressure::Looks::default(),
                            measures: false,
                            uses: ReadUse::EVERYTHING,
                            loses_at: None,
                        });
                    }
                }
            }
        }
        let sequence = jobs.len() as u64;
        let resources =
            jobs.iter().map(|pending| (pending.job.resource.clone(), ResourceAdmission::default())).collect();
        let families = jobs.iter().map(|pending| (pending.job.family.clone(), Duration::ZERO)).collect();
        Ok(Self {
            jobs,
            routes,
            focused: BTreeMap::new(),
            focused_families: BTreeMap::new(),
            resources,
            held: BTreeSet::new(),
            held_targets: BTreeSet::new(),
            not_offered: BTreeSet::new(),
            answered_by: BTreeMap::new(),
            silent,
            families,
            statements: BTreeMap::new(),
            questions: BTreeMap::new(),
            question_uses: BTreeMap::new(),
            question_looks: BTreeMap::new(),
            asked_before_polls: BTreeMap::new(),
            other_work_ends: None,
            sequence,
            active: None,
            completed: None,
            clock: None,
        })
    }
    pub fn schedules(&self) -> impl Iterator<Item = &FleetSchedule<N>> {
        self.jobs.iter().map(|pending| &pending.job.schedule)
    }
    /// Every read that comes back by itself.
    pub fn periodic_jobs(&self) -> impl Iterator<Item = &Job<N>> {
        self.jobs.iter().map(|pending| &pending.job)
    }
    /// The resource that this connection's reads share with others, if this shard reads it.
    pub fn resource_of(&self, connection: &str) -> Option<&str> {
        self.routes.values().find(|route| route.connection == connection).map(|route| route.resource.as_str())
    }
    /// The pools that rest because two of their databases gave no answer.
    pub fn resting_pools(&self) -> impl Iterator<Item = (&str, &PoolSilence)> {
        self.silent.resting_pools()
    }
    /// Whether this shard reads anything of this resource.
    pub fn reads_from(&self, resource: &str) -> bool {
        self.resources.contains_key(resource)
    }
    pub fn is_all_held(&self) -> bool {
        self.jobs.iter().all(|pending| self.is_held(&pending.job))
    }
    fn is_held(&self, job: &Job<N>) -> bool {
        self.holds(&job.resource, &job.target) || self.not_offered.contains(&job.key)
    }
    /// Nothing is left to do before a server has changed.
    pub fn is_nothing_offered(&self) -> bool {
        !self.jobs.is_empty()
            && self.focused.is_empty()
            && self.jobs.iter().all(|pending| self.not_offered.contains(&pending.job.key))
    }
    /// It's asked again for what it didn't offer once it is another one than before.
    pub fn answered_by(&mut self, job: &Job<N>, server: AnsweredBy) {
        let before = self.answered_by.insert(job.key.clone(), server.clone());
        if before.is_some_and(|before| before != server) {
            let keys = self.keys_of(&job.target);
            self.not_offered.retain(|key| !keys.contains(key));
        }
    }
    fn holds(&self, resource: &str, target: &str) -> bool {
        self.held.contains(resource) || self.held_targets.contains(target)
    }
    /// Start nothing on these resources until the next call leaves them out.
    pub fn hold(&mut self, resources: BTreeSet<String>) {
        self.held = resources;
    }
    /// Start nothing for these targets until the next call leaves them out. The others of their resource go on.
    pub fn hold_targets(&mut self, targets: BTreeSet<String>) {
        self.held_targets = targets;
    }
    /// The journal keys of everything that is scheduled for this target.
    pub fn keys_of(&self, target: &str) -> Vec<String> {
        self.periodic_jobs().filter(|job| job.target == target).map(|job| job.key.clone()).collect()
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn take(&mut self, now: Duration) -> Result<Option<Work<N>>> {
        self.take_allowed(now, |_| true)
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn take_allowed(&mut self, now: Duration, allowed: impl Fn(&FocusedJob) -> bool) -> Result<Option<Work<N>>> {
        self.take_fitting(now, allowed, |_| true)
    }
    /// `fits` is asked only about a read that is due. One that doesn't fit keeps its turn and lets others pass.
    pub fn take_fitting(
        &mut self,
        now: Duration,
        allowed: impl Fn(&FocusedJob) -> bool,
        fits: impl Fn(Due<'_, N>) -> bool,
    ) -> Result<Option<Work<N>>> {
        if self.active.is_some()
            || self.clock.as_ref().is_some_and(|clock| clock.pending_job.is_some() || clock.sequence != self.sequence)
        {
            return Err(locate_error!(state_failed()));
        }
        self.keep_measuring(now)?;
        let deadlines = self.deadlines(now, &allowed);
        let starts = |pending: &ScheduledJob<N>| {
            self.periodic_admission_at(pending, now, &deadlines) == Some(now)
                && fits(Due::Scheduled(&pending.job.schedule))
        };
        let when_busy_at = |pending: &ScheduledJob<N>| self.when_busy_at(pending, now, &deadlines.past_load);
        // Only a poll goes before a question about an incident. But a full pool refuses one question after the other,
        // for hours. After each refusal, a read that the pool owes a turn goes before its next question.
        let goes_before_questions = |pending: &&ScheduledJob<N>| {
            matches!(deadlines.rank(pending, now), Rank::Owed | Rank::Expiring | Rank::Overdue)
                && self.resources.get(&pending.job.resource).is_some_and(|pool| pool.refused_question)
                && starts(pending)
        };
        let reads_first = self.jobs.iter().filter(goes_before_questions);
        let reads_first = reads_first.map(|pending| pending.job.resource.as_str()).collect::<BTreeSet<_>>();
        let goes_before_polls = |question: &FocusedAdmission| {
            !reads_first.contains(question.job.resource.as_str())
                && deadlines.question_goes_first_at(question).is_some_and(|at| at <= now)
        };
        let follows_its_poll = |question: &FocusedAdmission| {
            self.follows_its_poll(question) && deadlines.leaves_polls(now, self.question_takes(&question.job))
        };
        let follow_up = self
            .focused
            .iter()
            .filter(|(_, pending)| {
                self.focus_admission_at(pending, now, &allowed, &deadlines) == Some(now)
                    && fits(Due::Focused(&pending.job))
            })
            .max_by_key(|(key, pending)| {
                let waits_for_read = reads_first.contains(pending.job.resource.as_str());
                let first = (follows_its_poll(pending), goes_before_polls(pending));
                (!waits_for_read, first, self.precedence(pending, now), Reverse(*key))
            });
        let scheduled = self
            .jobs
            .iter()
            .enumerate()
            .filter(|(_, pending)| {
                let goes_before = |question: &FocusedAdmission| {
                    let is_ahead = goes_before_polls(question) || follows_its_poll(question);
                    let rank = deadlines.rank(pending, now);
                    (rank == Rank::Poll && !is_ahead)
                        || (rank == Rank::Expiring && !self.goes_before_expiring(question, pending))
                        || deadlines.goes_before_question_at(pending).is_some_and(|at| at <= now)
                        || (pending.job.resource == question.job.resource && goes_before_questions(pending))
                };
                follow_up.is_none_or(|(_, question)| goes_before(question)) && starts(pending)
            })
            .max_by(|(_, left), (_, right)| deadlines.urgency(left, right, now))
            .map(|(index, _)| index);
        let when_busy = scheduled.map(|index| when_busy_at(&self.jobs[index])).unwrap_or_default();
        let passed_over = scheduled.and_then(|index| self.passed_over(now, &self.jobs[index], &deadlines.past_load));
        let follow_up = follow_up.filter(|_| scheduled.is_none()).map(|(key, _)| key.clone());
        let next_sequence = self.sequence.checked_add(1).ok_or_else(|| locate_error!(state_failed()))?;
        let mut postponed = Duration::ZERO;
        let (rested, ready, work) = if let Some(key) = follow_up {
            let question = self.focused.get(&key);
            let ready = question.map_or(now, |pending| self.focus_ready_at(pending));
            let pool = question.and_then(|pending| self.resources.get(&pending.job.resource));
            postponed = pool.map_or(Duration::ZERO, |pool| pool.batch_due.saturating_sub(now));
            let rested = question.and_then(|pending| self.rest_before_question(pending, postponed));
            let pending = self.focused.get_mut(&key).ok_or_else(|| locate_error!(state_failed()))?;
            pending.turn = self.sequence;
            pending.status = FocusStatus::Admitted;
            if pending.job.live.as_ref().is_some_and(|live| live.before_polls) {
                self.asked_before_polls.insert(pending.job.target.clone(), now);
            }
            (rested, ready, Work::Focused(pending.job.clone()))
        } else {
            let Some(index) = scheduled else { return Ok(None) };
            if let Some(read) = passed_over {
                self.jobs[read].turned_away_at = Some(now);
            }
            self.jobs[index].turn = self.sequence;
            let pending = &self.jobs[index];
            (self.rest_before(pending), self.periodic_ready_at(pending), Work::Scheduled(pending.job.clone()))
        };
        self.sequence = next_sequence;
        let waiting_focus = self
            .focused
            .values()
            .filter(|pending| {
                pending.status == FocusStatus::Pending
                    && ScheduleClass::bounded(&pending.job.budget)
                    && self.focus_ready_at(pending) <= now
                    && !self.holds(&pending.job.resource, &pending.job.target)
                    && allowed(&pending.job)
                    && fits(Due::Focused(&pending.job))
            })
            .map(|pending| native_reservation(&pending.job.budget))
            .max();
        let key = work.key();
        self.active = Some(Admission { key, rested, postponed, ready, started: now, waiting_focus, when_busy });
        Ok(Some(work))
    }
    pub fn finish(&mut self, now: Duration, outcome: Outcome) -> Result<()> {
        self.settle(now, outcome, ReadCost::default(), &LoadCheck::default())
    }
    pub fn settle(&mut self, now: Duration, outcome: Outcome, cost: ReadCost, load: &LoadCheck) -> Result<()> {
        if outcome.kind().sent_nothing()
            && (cost != ReadCost::default()
                || matches!(outcome, Outcome::FocusedRetry { source_work, .. } if source_work != SourceWorkState::NotStarted))
        {
            return Err(locate_error!(state_failed()));
        }
        let active = self.active.as_ref().ok_or_else(|| locate_error!(state_failed()))?.key.clone();
        match &active {
            WorkKey::Scheduled { key } => {
                if matches!(outcome, Outcome::FocusedComplete { .. } | Outcome::FocusedRetry { .. }) {
                    return Err(locate_error!(state_failed()));
                }
                let index = self.static_index(key)?;
                let completion = self.completion(index, now, &outcome, cost, load)?;
                let asked = AskedDatabase::by_schedule(&completion.job.job, &outcome, self.elapsed(now)?);
                self.silent.learn(outcome.kind(), asked, now);
                self.resources.insert(completion.job.job.resource.clone(), completion.resource);
                if let Some(due) = completion.family_due {
                    self.families.insert(completion.job.job.family.clone(), due);
                }
                self.jobs[index] = completion.job;
                if matches!(outcome, Outcome::NotOffered) {
                    self.not_offered.insert(key.clone());
                }
            }
            WorkKey::Focused { key } => {
                let elapsed = self.elapsed(now)?;
                self.finish_focus(key, now, &outcome, cost, load)?;
                self.asked_for(key, &outcome, elapsed);
                self.answered_about(key, &outcome, now);
            }
        }
        self.active = None;
        self.completed = Some(active);
        Ok(())
    }
    /// How long the work that was just taken had to wait for its turn, although it could have started.
    pub fn waited(&self) -> Duration {
        self.active.as_ref().map_or(Duration::ZERO, |work| work.started.saturating_sub(work.ready))
    }
    /// What the work that was just taken does if its server is still too busy for it.
    pub fn when_busy(&self) -> WhenBusy {
        self.active.as_ref().map(|work| work.when_busy).unwrap_or_default()
    }
    /// How long the pool of the work that was just taken still had to rest, when nothing else kept that work waiting, and
    /// how much of its rest comes only after that work.
    pub fn rested(&self) -> Option<PoolRest> {
        self.active.as_ref()?.rested
    }
    /// The seconds that the work which has just finished has to wait at least, for itself and for its resource.
    pub fn rest(&self, now: Duration) -> Option<u32> {
        let at = match self.completed.as_ref()? {
            WorkKey::Scheduled { key } => self.periodic_ready_at(&self.jobs[self.static_index(key).ok()?]),
            WorkKey::Focused { key } => self.focus_ready_at(self.focused.get(key)?),
        };
        u32::try_from(at.saturating_sub(now).as_millis().div_ceil(1000)).ok()
    }
    fn elapsed(&self, now: Duration) -> Result<Duration> {
        let admitted = self.active.as_ref().ok_or_else(|| locate_error!(state_failed()))?;
        now.checked_sub(admitted.started).ok_or_else(|| locate_error!(state_failed()))
    }
    fn completion(
        &self,
        index: usize,
        now: Duration,
        outcome: &Outcome,
        cost: ReadCost,
        load: &LoadCheck,
    ) -> Result<Completion<N>> {
        let mut pending = self.jobs[index].clone();
        let elapsed = self.elapsed(now)?;
        let was_early = pending.is_early_at(now.saturating_sub(elapsed));
        pending.attempts = pending.attempts.checked_add(1).ok_or_else(|| locate_error!(state_failed()))?;
        let kind = outcome.kind();
        pending.awaiting_first_attempt &= matches!(kind, OutcomeKind::NoRoom);
        pending.had_turn(kind, now.saturating_sub(elapsed), elapsed);
        let asked = AskedDatabase::by_schedule(&pending.job, outcome, elapsed);
        let second_try = self.silent.second_try(asked);
        if second_try.is_none() {
            pending.failures = kind.failures_after(outcome.had_login(), pending.failures)?;
        }
        pending.continuation = pending.continuation_after(outcome)?;
        // A read that went anyway can be complete although its check had no number at all.
        let shows_its_check = matches!(kind, OutcomeKind::Complete) && self.when_busy() == WhenBusy::WaitsForRoom;
        pending.has_load_check = load.is_measured() || (pending.has_load_check && !shows_its_check);
        pending.looks.learn(load);
        let measured_nothing = std::mem::take(&mut pending.measures) && !load.is_measured();
        // A refused read stays due since then.
        if let Some(wait) = second_try {
            (pending.due, pending.early_by, pending.late_by) =
                (now.saturating_add(wait), Duration::ZERO, Duration::ZERO);
        } else if !matches!(kind, OutcomeKind::Pressure) {
            let usual = pending.next_delay(outcome);
            let delay = pending.early_retry(outcome, usual).unwrap_or(usual);
            if !matches!(kind, OutcomeKind::NoRoom | OutcomeKind::AdmissionExpired) {
                pending.early_by = usual - delay;
            }
            pending.due = now.saturating_add(delay);
            pending.late_by = Duration::ZERO;
        }
        pending.expired =
            if matches!(kind, OutcomeKind::AdmissionExpired) { pending.expired.saturating_add(1) } else { 0 };
        if matches!(kind, OutcomeKind::Complete) {
            pending.due = self.renewed_deadline(&pending, now);
        }
        pending.protected_deadline = catalog::deadline(&pending.job.schedule, pending.due)?;
        let schedule = &pending.job.schedule;
        let is_poll = ScheduleClass::for_schedule(schedule) == ScheduleClass::Incident;
        let mut spacing = cadence::Spacing::periodic(schedule, elapsed, cost);
        // A poll's turn can be shorter for its pool, but not for a server that is too busy.
        let rest_when_busy = spacing.batch;
        if is_poll && self.is_taking_turn(&pending.job.resource, now) {
            (spacing.batch, spacing.focus) = (ScheduleClass::poll_gap(), ScheduleClass::poll_gap());
        }
        let reservation = native_reservation(&schedule.budget);
        let for_pool = self.silent.for_pool(kind, asked);
        let mut resource =
            self.resource_completion(&pending.job.resource, now, for_pool, spacing, reservation, is_poll)?;
        if second_try.is_some() {
            resource.poll_due = resource.poll_due.min(pending.due).max(resource.allowance.ready_at());
        }
        if !matches!(kind, OutcomeKind::Skipped { .. } | OutcomeKind::NoRoom | OutcomeKind::AdmissionExpired) {
            resource.last_reads.record(schedule, now.saturating_sub(elapsed));
            resource.refused_question &= is_poll;
            if was_early && !matches!(kind, OutcomeKind::NotStarted | OutcomeKind::Pressure) {
                resource.retry_due = now.saturating_add(early_retry::POOL_GAP);
            }
        }
        resource.learn(kind, load, pending.asked(), now);
        let was_sent = !matches!(kind, OutcomeKind::Skipped { .. }) && !kind.sent_nothing();
        if was_sent && self.when_busy() == WhenBusy::GoesAnyway {
            let is_refused = matches!(kind, OutcomeKind::Pressure);
            // The next read would find the same, so it waits as long as a poll that was refused.
            let rest = if is_refused { rest_when_busy.max(RESOURCE_GAP) } else { rest_when_busy };
            resource.pressure.went_past(now.saturating_add(rest));
            pending.turned_away_at = is_refused.then_some(now);
        }
        if measured_nothing {
            resource.pressure.tried(pending.asked(), now);
        }
        let family_due = (!matches!(kind, OutcomeKind::Skipped { .. })).then_some(pending.due);
        Ok(Completion { job: pending, resource, family_due })
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn wait(&self, now: Duration) -> Duration {
        self.wait_allowed(now, |_| true)
    }
    pub fn wait_allowed(&self, now: Duration, allowed: impl Fn(&FocusedJob) -> bool) -> Duration {
        self.wait_fitting(now, allowed, |_| true)
    }
    /// The time until the next read is due. One that is due but doesn't fit waits for room instead.
    pub fn wait_fitting(
        &self,
        now: Duration,
        allowed: impl Fn(&FocusedJob) -> bool,
        fits: impl Fn(Due<'_, N>) -> bool,
    ) -> Duration {
        let deadlines = self.deadlines(now, &allowed);
        let periodic = self
            .jobs
            .iter()
            .filter_map(|pending| {
                let at = self.periodic_admission_at(pending, now, &deadlines)?;
                (at > now || fits(Due::Scheduled(&pending.job.schedule))).then_some(at)
            })
            .min()
            .unwrap_or(now.saturating_add(RESOURCE_GAP));
        self.focused
            .values()
            .filter_map(|pending| {
                let at = self.focus_admission_at(pending, now, &allowed, &deadlines)?;
                (at > now || fits(Due::Focused(&pending.job))).then_some(at)
            })
            .fold(periodic, Duration::min)
            .saturating_sub(now)
    }
    /// When a poll first saw the live request, as long as nothing was asked about it yet.
    pub fn first_question_since(&self, key: &str) -> Option<chrono::DateTime<chrono::Utc>> {
        self.focused.get(key).and_then(FocusedAdmission::live).map(|live| live.first_seen_at)
    }
    /// Whether a question about an incident could be asked now.
    pub fn has_question(
        &self,
        now: Duration,
        allowed: impl Fn(&FocusedJob) -> bool,
        fits: impl Fn(Due<'_, N>) -> bool,
    ) -> bool {
        let deadlines = self.deadlines(now, &allowed);
        self.focused.values().any(|pending| {
            self.focus_admission_at(pending, now, &allowed, &deadlines) == Some(now) && fits(Due::Focused(&pending.job))
        })
    }
    /// How long until the next activity or deadlock poll is due. A held one comes later.
    pub fn until_next_poll(&self, now: Duration) -> Duration {
        let polls = self
            .jobs
            .iter()
            .filter(|pending| !self.is_held(&pending.job))
            .filter(|pending| ScheduleClass::for_schedule(&pending.job.schedule) == ScheduleClass::Incident);
        let turns = self.turns_past_load();
        polls.map(|poll| self.ready_in_turn_at(poll, &turns)).min().map_or(RESOURCE_GAP, |due| due.saturating_sub(now))
    }
    fn focus_admission_at(
        &self,
        pending: &FocusedAdmission,
        now: Duration,
        allowed: &impl Fn(&FocusedJob) -> bool,
        deadlines: &PeriodicDeadlines<'_>,
    ) -> Option<Duration> {
        let held = self.holds(&pending.job.resource, &pending.job.target);
        if pending.status != FocusStatus::Pending || held || !allowed(&pending.job) {
            return None;
        }
        let at = self.focus_ready_at(pending).max(now);
        // The first question about a live request can't wait for an opening that costly polls may never leave.
        let in_time = self.may_hurry(pending) && deadlines.leaves_polls(at, self.question_takes(&pending.job));
        if in_time || deadlines.permits(&pending.job, at) {
            return Some(at);
        }
        deadlines.question_goes_first_at(pending).map(|first| first.max(at))
    }
    /// Whether a load is still too high for the scheduled work that has just finished.
    pub fn is_still_busy(&self) -> bool {
        let Some(WorkKey::Scheduled { key }) = &self.completed else { return false };
        let read = self.static_index(key).ok().map(|index| &self.jobs[index]);
        read.is_some_and(|read| self.resources[&read.job.resource].pressure.is_high(read.asked()))
    }
    fn static_index(&self, key: &str) -> Result<usize> {
        self.jobs.iter().position(|pending| pending.job.key == key).ok_or_else(|| locate_error!(state_failed()))
    }
    fn work(&self, key: &WorkKey) -> Result<Work<N>> {
        match key {
            WorkKey::Scheduled { key } => Ok(Work::Scheduled(self.jobs[self.static_index(key)?].job.clone())),
            WorkKey::Focused { key } => self
                .focused
                .get(key)
                .map(|pending| Work::Focused(pending.job.clone()))
                .ok_or_else(|| locate_error!(state_failed())),
        }
    }
    fn resource_completion(
        &self,
        key: &str,
        now: Duration,
        outcome: OutcomeKind,
        spacing: cadence::Spacing,
        reservation: Duration,
        is_poll: bool,
    ) -> Result<ResourceAdmission> {
        let mut resource = self.resources.get(key).cloned().ok_or_else(|| locate_error!(state_failed()))?;
        resource.attempts = resource.attempts.checked_add(1).ok_or_else(|| locate_error!(state_failed()))?;
        resource.max_reservation = resource.max_reservation.max(reservation);
        if !matches!(outcome, OutcomeKind::Skipped { .. }) && !outcome.sent_nothing() {
            resource.rest_after_read(now, outcome, spacing, is_poll)?;
        }
        Ok(resource)
    }
    fn periodic_ready_at(&self, pending: &ScheduledJob<N>) -> Duration {
        self.held_until(pending).max(self.pool_ready_for(pending))
    }
    /// Without the rest of its pool.
    fn held_until(&self, pending: &ScheduledJob<N>) -> Duration {
        pending
            .due
            .max(self.families.get(&pending.job.family).copied().unwrap_or_default())
            .max(self.early_turn(pending))
            .max(self.load_allows_at(pending))
            .max(self.silent.rests_until(&pending.job.resource, &pending.job.connection))
    }
    fn pool_ready_for(&self, pending: &ScheduledJob<N>) -> Duration {
        self.resources.get(&pending.job.resource).map_or(Duration::ZERO, |state| {
            match ScheduleClass::for_schedule(&pending.job.schedule) {
                ScheduleClass::Incident => state.poll_due,
                ScheduleClass::Background if ScheduleClass::short_batch(&pending.job.schedule) => state.batch_due,
                ScheduleClass::Background => state.due,
            }
        })
    }
    fn rest_before(&self, pending: &ScheduledJob<N>) -> Option<PoolRest> {
        let pool = self.resources.get(&pending.job.resource)?;
        pool.rest_between(self.held_until(pending), self.pool_ready_for(pending), Duration::ZERO)
    }
}

impl ResourceAdmission {
    /// The rest that work found in this pool which could have started without it, and what this work puts off.
    fn rest_between(&self, held_until: Duration, rests_until: Duration, postponed: Duration) -> Option<PoolRest> {
        let rest = rests_until.saturating_sub(held_until);
        if rest.is_zero() && postponed.is_zero() {
            return None;
        }
        // The other deadlines are later only because of a fixed pause.
        let is_batch = rests_until == self.batch_due || !postponed.is_zero();
        let millis = |rest: Duration| u64::try_from(rest.as_millis()).unwrap_or(u64::MAX);
        let reason = if rests_until == self.allowance.ready_at() && !rest.is_zero() {
            RestReason::PoolAllowance
        } else if is_batch {
            self.batch_reason
        } else {
            RestReason::Pause
        };
        Some(PoolRest { ms: millis(rest), postponed_ms: millis(postponed), reason })
    }
}

impl<N> ScheduledJob<N> {
    fn continuation_after(&self, outcome: &Outcome) -> Result<Option<NextBatch>> {
        match outcome {
            Outcome::ContinueBatch(_)
                if !matches!(self.job.schedule.collection, ScheduledCollection::QueryHistory { .. }) =>
            {
                Err(locate_error!(state_failed()))
            }
            Outcome::ContinueBatch(next) => Ok(self.supports_continuation().then_some(*next)),
            Outcome::Complete
            | Outcome::LargeList
            | Outcome::NotOffered
            | Outcome::More
            | Outcome::Expired { .. }
            | Outcome::Skipped { .. } => Ok(None),
            _ => Ok(self.continuation),
        }
    }

    /// The last batch succeeded, and the next one belongs to the same interval.
    fn is_continuing(&self) -> bool {
        self.continuation.is_some() && self.failures == 0
    }

    fn supports_continuation(&self) -> bool {
        // A separate backfill lane shares the family timer and cannot borrow a continuation.
        matches!(self.job.schedule.collection,
            ScheduledCollection::QueryHistory { lookback_seconds, reconcile_seconds } if lookback_seconds == reconcile_seconds)
            && ScheduleClass::short_batch(&self.job.schedule)
    }

    fn next_delay(&self, outcome: &Outcome) -> Duration {
        if matches!(outcome.kind(), OutcomeKind::Skipped { more: true } | OutcomeKind::NoRoom) {
            return Duration::ZERO;
        }
        if matches!(outcome.kind(), OutcomeKind::AdmissionExpired) {
            // Each try holds up every other read for five seconds.
            if self.expired == 0 {
                return Duration::ZERO;
            }
            let every = Duration::from_secs(u64::from(self.job.schedule.every_seconds));
            return failure_delay(MIN_RESOURCE_GAP_SECONDS, self.expired).min(every);
        }
        if matches!(outcome, Outcome::Expired { resume: true })
            || matches!(outcome, Outcome::ContinueBatch(_)) && self.continuation.is_some()
        {
            return cadence::CONTINUATION_DELAY;
        }
        let regular = match outcome {
            Outcome::LargeList => catalog::longest_period(&self.job.schedule),
            _ => self.job.schedule.every_seconds,
        };
        // The costliest queries don't wait a whole period for their next try. Their pool rests as long as before.
        let period = match self.continuation {
            Some(NextBatch::TopQueries) => regular.min(MIN_RESOURCE_GAP_SECONDS),
            _ => regular,
        };
        failure_delay(period, self.failures) + jitter(&self.job, self.attempts)
    }
}
fn jitter<N>(job: &Job<N>, attempt: u32) -> Duration {
    spread(job, attempt, u64::from(job.schedule.jitter_seconds))
}
/// Up to so many seconds, the same in every run and another number for each job and attempt.
fn spread<N>(job: &Job<N>, attempt: u32, most: u64) -> Duration {
    let hash = digest(format!("{}:{attempt}", job.key).as_bytes());
    let random = u64::from_str_radix(&hash[..16], 16).expect("SHA-256 is hexadecimal");
    Duration::from_secs(random % (most + 1))
}
fn failure_delay(period_seconds: u32, failures: u32) -> Duration {
    failure_delay_up_to(MAX_FAILURE_DELAY, period_seconds, failures)
}
fn failure_delay_up_to(longest: Duration, period_seconds: u32, failures: u32) -> Duration {
    let period = Duration::from_secs(u64::from(period_seconds));
    let multiplier = 1u32 << failures.saturating_sub(1).min(10);
    period.saturating_mul(multiplier).min(longest.max(period))
}
#[cfg(test)]
mod focused_tests;
#[cfg(test)]
mod tests;
