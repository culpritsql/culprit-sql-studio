//! Persisted admission is independent of native schedules and probes.
//! Delays use monotonic elapsed time. The wall anchor is only for restart.
use chrono::{DateTime, Datelike, Utc};
use culprit_model::{CaptureIdentity, LimitedResource, Result, locate_error, plan::digest, valid_digest};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DiagnosticCaptureRef, RestReason, SourceWorkState,
    collector_fleet::{MAX_FLEET_TARGETS, MAX_TARGET_SCHEDULES},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

pub const MIN_RESOURCE_GAP_SECONDS: u32 = 60;

pub fn state_failed() -> culprit_model::Error {
    culprit_model::Error::internal(culprit_model::t!("fleet.state_failed"))
}

pub const MAX_FOCUSED_JOBS: usize = 256;
pub const MAX_FOCUSED_FAMILIES: usize = 1024;
pub const MAX_FOCUS_COOLDOWN_SECONDS: u32 = 86_400;

/// What decides the turn of a question about a live request.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LiveRequest {
    /// When a poll first saw it in trouble.
    pub first_seen_at: DateTime<Utc>,
    /// Since when it runs, if it is only slow. None if others wait for it or it waits for others.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runs_since: Option<DateTime<Utc>>,
    /// The digest of what its engine calls the same statement. None if the engine doesn't say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
    /// It waits for a lock. What the session that holds the lock runs can be gone in seconds, so the question about it also
    /// goes before the polls that are due. Once for each poll that finds such a wait.
    pub before_polls: bool,
}
impl LiveRequest {
    fn is_valid(&self) -> bool {
        valid_wall(self.first_seen_at)
            && self.runs_since.is_none_or(valid_wall)
            && self.statement.as_deref().is_none_or(valid_digest)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FocusedJob {
    pub key: String,
    pub episode_id: String,
    pub episode_stage_key: String,
    pub recipe_id: String,
    pub recipe_version: u32,
    pub target: String,
    pub connection: String,
    pub subject: CollectionSubject,
    pub resource: String,
    pub family: String,
    pub budget: CollectionBudget,
    pub cooldown_seconds: u32,
    /// The live request, if this is the first question of its kind about it. The request can be gone at any moment, so
    /// this question goes first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<LiveRequest>,
    /// The server refused this question before, and nothing says that it answers now. So every other one goes first.
    pub refused_before: bool,
}
impl FocusedJob {
    pub fn asked_again_after_a_refusal(self) -> Self {
        Self { live: None, refused_before: true, ..self }
    }
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.key)
            && valid_digest(&self.episode_id)
            && valid_digest(&self.episode_stage_key)
            && identifier(&self.target)
            && identifier(&self.connection)
            && identifier(&self.resource)
            && identifier(&self.recipe_id)
            && self.recipe_version > 0
            && self.subject.validate().is_ok()
            && self.budget.validate().is_ok()
            && valid_cooldown(self.cooldown_seconds)
            && self.live.as_ref().is_none_or(LiveRequest::is_valid)
            && !(self.refused_before && self.live.is_some())
            && focus_family_key(&self.target, &self.recipe_id).is_ok_and(|key| key == self.family)
    }
    pub fn matches(&self, intent: &IntentIdentity<'_>) -> bool {
        self.is_valid()
            && self.key == intent.key
            && self.episode_stage_key == intent.episode_stage_key
            && self.episode_id == intent.episode_id
            && self.recipe_id == intent.recipe_id
            && self.recipe_version == intent.recipe_version
            && &self.budget == intent.budget
            && self.subject == intent.subject
    }
}
/// Identity read only after the installed native owner has admitted the entire intent.
pub struct IntentIdentity<'a> {
    pub key: String,
    pub episode_stage_key: String,
    pub episode_id: &'a str,
    pub recipe_id: &'a str,
    pub recipe_version: u32,
    pub budget: &'a CollectionBudget,
    pub subject: CollectionSubject,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum WorkKey {
    Scheduled { key: String },
    Focused { key: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum FocusStatus {
    Pending,
    Admitted,
    Completed { result: DiagnosticCaptureRef },
}
impl FocusStatus {
    /// It has its result, and stays only until the archive has that too.
    pub fn is_completed(&self) -> bool {
        matches!(self, Self::Completed { .. })
    }
}

pub fn focus_family_key(target: &str, recipe: &str) -> Result<String> {
    serde_json::to_vec(&("diagnostic-focus-family-v1", target, recipe))
        .map(|bytes| digest(&bytes))
        .map_err(|_| locate_error!(state_failed()))
}
pub fn identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}
pub fn valid_cooldown(seconds: u32) -> bool {
    (MIN_RESOURCE_GAP_SECONDS..=MAX_FOCUS_COOLDOWN_SECONDS).contains(&seconds)
}

pub const MAX_SCHEDULED_JOBS: usize = MAX_FLEET_TARGETS * MAX_TARGET_SCHEDULES * 2;
pub const MAX_SCHEDULE_FAMILIES: usize = MAX_FLEET_TARGETS * MAX_TARGET_SCHEDULES;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleClock {
    pub revision: u64,
    pub sequence: u64,
    pub wall: DateTime<Utc>,
    /// An uncompleted backend call has no established native end, regardless of elapsed wall time.
    pub pending_job: Option<WorkKey>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delay {
    observed_at: DateTime<Utc>,
    remaining_ms: u64,
}
impl Delay {
    pub fn new(due: Duration, now: Duration, wall: DateTime<Utc>) -> Result<Self> {
        Ok(Self { observed_at: wall, remaining_ms: Self::remaining_ms(due, now)? })
    }

    pub(super) fn remaining_ms(due: Duration, now: Duration) -> Result<u64> {
        let remaining = due.saturating_sub(now);
        // Truncating a sub-millisecond delay would make the persisted admission earlier than the live one.
        let millis = remaining.as_millis() + u128::from(!remaining.subsec_nanos().is_multiple_of(1_000_000));
        millis.try_into().map_err(|_| locate_error!(state_failed()))
    }
    pub fn restore(
        &self,
        clock: &ScheduleClock,
        now: Duration,
        wall: DateTime<Utc>,
        maximum: Duration,
        pending: bool,
    ) -> Result<Duration> {
        if !valid_wall(self.observed_at)
            || self.observed_at > clock.wall
            || Duration::from_millis(self.remaining_ms) > maximum
        {
            return Err(locate_error!(state_failed()));
        }
        // A rollback cannot earn elapsed cooldown, even for a row written before the most recent admission.
        let elapsed = if !pending && wall >= clock.wall {
            (wall - self.observed_at).to_std().map_err(|_| locate_error!(state_failed()))?
        } else {
            Duration::ZERO
        };
        now.checked_add(Duration::from_millis(self.remaining_ms).saturating_sub(elapsed))
            .ok_or_else(|| locate_error!(state_failed()))
    }
    /// The same wait, if it isn't longer than this.
    pub(super) fn at_most(&self, longest: Duration) -> Self {
        let longest = u64::try_from(longest.as_millis()).unwrap_or(u64::MAX);
        Self { remaining_ms: self.remaining_ms.min(longest), ..self.clone() }
    }
    /// How long it had been over when the schedule was last saved. The time without a collector doesn't count.
    pub fn late_by(&self, clock: &ScheduleClock) -> Duration {
        let passed = (clock.wall - self.observed_at).to_std().unwrap_or_default();
        passed.saturating_sub(Duration::from_millis(self.remaining_ms))
    }
}
/// What the next batch of an unfinished query-history interval reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NextBatch {
    /// The SQL and plans of the interval's costliest queries.
    TopQueries,
    Rest,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobState {
    pub delay: Delay,
    pub protected_deadline: Delay,
    pub continuation: Option<NextBatch>,
    pub attempts: u32,
    pub failures: u32,
    pub early_by_ms: u64,
    pub turn: u64,
    /// Whether the source of this read checks its load first, as far as its last answer shows.
    pub has_load_check: bool,
    /// How long its last complete read took. The next run finds a place for it between the polls with that.
    pub took_ms: Option<u64>,
}
impl JobState {
    pub(super) fn fit(&mut self, longest: Duration, grace: Duration) {
        self.delay = self.delay.at_most(longest);
        self.protected_deadline =
            self.protected_deadline.at_most(Duration::from_millis(self.delay.remaining_ms).saturating_add(grace));
    }
    pub fn restore_deadlines(
        &self,
        clock: &ScheduleClock,
        now: Duration,
        wall: DateTime<Utc>,
        pending: bool,
        maximum: Duration,
        grace: Duration,
    ) -> Result<(Duration, Duration)> {
        let due_remaining = Duration::from_millis(self.delay.remaining_ms);
        let protected_remaining = Duration::from_millis(self.protected_deadline.remaining_ms);
        if self.protected_deadline.observed_at != self.delay.observed_at
            || protected_remaining < due_remaining
            || protected_remaining - due_remaining > grace
        {
            return Err(locate_error!(state_failed()));
        }
        let due = self.delay.restore(clock, now, wall, maximum, pending)?;
        let protected = self.protected_deadline.restore(clock, now, wall, maximum + grace, pending)?;
        // Uncertain wall-clock ordering cannot replenish a catalog's right to yield. Native/resource
        // reservations keep their existing conservative rollback behavior independently.
        Ok((due, if wall < clock.wall { due } else { protected }))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceState {
    pub delays: ResourceDelays,
    pub waited: WaitedReads,
    pub(super) last_question: Option<QuestionTurn>,
    pub rests: Vec<RestState>,
    pub attempts: u64,
    pub max_reservation_ms: u64,
}

/// One cursor per pool. This stays bounded even when all databases have active investigations.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct QuestionTurn {
    pub target: String,
    pub turn: u64,
}

/// How long ago a pool last read query history, and anything else but a poll. It owes both a turn from time to time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitedReads {
    pub query_history_ms: u64,
    pub others_ms: u64,
}

/// A load that was too high for a read.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Load {
    /// Of the database that this target reads.
    Database(String),
    Pool,
    Server,
    /// The source of this target refused a read and didn't say whose load it was, so it can be any of them.
    Unmeasured(String),
}

impl Load {
    pub fn concerns(&self, target: &str) -> bool {
        !matches!(self, Self::Database(own) if own != target)
    }
}

/// How long the reads that share a load wait. The time since `ResourceDelays::observed_at` counts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestState {
    pub load: Load,
    /// What of it was too high. None if nobody knows.
    pub resource: Option<LimitedResource>,
    pub refusals: u32,
    /// Whether the check of a read found it, so that another check can end it. Otherwise the server refused a read itself.
    pub by_check: bool,
    /// Whether not even the reads that ask for no load may start before the next try.
    pub holds_all: bool,
    pub next_try_ms: u64,
    pub until_ms: u64,
    /// How long another refusal still makes the next rest longer.
    pub remembered_ms: u64,
}

/// One settlement establishes all delays. They must earn the same elapsed time on restart.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceDelays {
    observed_at: DateTime<Utc>,
    repaid_ms: u64,
    poll_ms: u64,
    batch_ms: u64,
    batch_reason: RestReason,
    focus_ms: u64,
    heavy_ms: u64,
    retry_ms: u64,
}

pub struct ResourceDeadlines {
    /// When the shared allowance has recovered the cost of all earlier reads.
    pub repaid: Duration,
    pub heavy: Duration,
    pub focus: Duration,
    pub batch: Duration,
    /// What the pool rests for until `batch`.
    pub batch_reason: RestReason,
    pub poll: Duration,
    /// Before then no failed read of this pool gets an early retry.
    pub retry: Duration,
}

impl ResourceDeadlines {
    pub fn checkpoint(self, now: Duration, wall: DateTime<Utc>) -> Result<ResourceDelays> {
        Ok(ResourceDelays {
            observed_at: wall,
            repaid_ms: Delay::remaining_ms(self.repaid, now)?,
            poll_ms: Delay::remaining_ms(self.poll, now)?,
            batch_ms: Delay::remaining_ms(self.batch, now)?,
            batch_reason: self.batch_reason,
            focus_ms: Delay::remaining_ms(self.focus, now)?,
            heavy_ms: Delay::remaining_ms(self.heavy, now)?,
            retry_ms: Delay::remaining_ms(self.retry, now)?,
        })
    }
}

impl ResourceState {
    pub fn restore_deadlines(
        &self,
        clock: &ScheduleClock,
        now: Duration,
        wall: DateTime<Utc>,
        pending: bool,
        maximum: Duration,
    ) -> Result<ResourceDeadlines> {
        let ResourceDelays { observed_at, repaid_ms, poll_ms, batch_ms, batch_reason, focus_ms, heavy_ms, retry_ms } =
            self.delays;
        // Nobody knows how a read ended that was interrupted, so the polls wait for a whole gap too.
        let gap_ms = u64::from(MIN_RESOURCE_GAP_SECONDS) * 1_000;
        let is_failure = poll_ms >= gap_ms;
        if repaid_ms.saturating_sub(gap_ms) > poll_ms
            || poll_ms > batch_ms
            || batch_ms > focus_ms
            || focus_ms > heavy_ms
            || (pending && !is_failure)
        {
            return Err(locate_error!(state_failed()));
        }
        let restore = |remaining_ms| Delay { observed_at, remaining_ms }.restore(clock, now, wall, maximum, pending);
        Ok(ResourceDeadlines {
            repaid: restore(repaid_ms)?,
            heavy: restore(heavy_ms)?,
            focus: restore(focus_ms)?,
            batch: restore(batch_ms)?,
            batch_reason,
            poll: restore(poll_ms)?,
            retry: restore(retry_ms)?,
        })
    }

    /// An interrupted read says nothing about the load, so the time since then counts as for any other wait.
    pub fn restore_rest(
        &self,
        remaining_ms: u64,
        clock: &ScheduleClock,
        now: Duration,
        wall: DateTime<Utc>,
        maximum: Duration,
    ) -> Result<Duration> {
        Delay { observed_at: self.delays.observed_at, remaining_ms }.restore(clock, now, wall, maximum, false)
    }

    /// Each load and resource once, and none that more reads were refused for than there were.
    pub fn has_valid_rests(&self) -> bool {
        let loads = self.rests.iter().map(|rest| (&rest.load, rest.resource)).collect::<BTreeSet<_>>();
        loads.len() == self.rests.len()
            && self.rests.iter().all(|rest| rest.refusals > 0 && u64::from(rest.refusals) <= self.attempts)
            && self.rests.iter().all(|rest| rest.until_ms <= rest.remembered_ms)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FocusState {
    pub job: FocusedJob,
    pub delay: Delay,
    pub attempts: u32,
    pub failures: u32,
    pub turn: u64,
    pub status: FocusStatus,
    /// The database took the question, whatever came of it. A pool that was at its limit didn't.
    pub asked: bool,
    pub last_attempt: Option<CaptureIdentity>,
    pub source_work: SourceWorkState,
}
impl FocusState {
    pub fn is_valid(&self) -> bool {
        self.job.is_valid()
            && self.failures <= self.attempts
            && valid_wall(self.delay.observed_at)
            && self.last_attempt.as_ref().is_none_or(valid_attempt)
            && (self.attempts > 0
                || (self.status == FocusStatus::Pending
                    && !self.asked
                    && self.last_attempt.is_none()
                    && self.source_work == SourceWorkState::NotStarted))
            && match &self.status {
                FocusStatus::Pending => self.source_work != SourceWorkState::Active,
                FocusStatus::Admitted => {
                    self.attempts > 0 && self.failures > 0 && self.source_work == SourceWorkState::Active
                }
                FocusStatus::Completed { result } => {
                    result.is_valid()
                        && self.attempts > 0
                        && self.failures == 0
                        && self.last_attempt.as_ref() == Some(&result.capture)
                        && self.source_work == SourceWorkState::Quiescent
                }
            }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FocusFamilyState {
    pub target: String,
    pub recipe_id: String,
    pub cooldown_seconds: u32,
    pub delay: Delay,
    pub first_delay: Delay,
}
impl FocusFamilyState {
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(locate_error!(state_failed()));
        }
        focus_family_key(&self.target, &self.recipe_id)
    }
    pub fn is_valid(&self) -> bool {
        identifier(&self.target)
            && identifier(&self.recipe_id)
            && valid_cooldown(self.cooldown_seconds)
            && valid_wall(self.delay.observed_at)
            && valid_wall(self.first_delay.observed_at)
    }
}

pub enum FocusMutation {
    Insert { key: String, state: FocusState },
    Update { key: String, state: FocusState },
    Remove { key: String },
}
pub enum FocusFamilyMutation {
    Upsert { key: String, state: FocusFamilyState },
    Remove { key: String },
}

#[derive(Clone)]
pub struct ScheduleState {
    pub clock: ScheduleClock,
    pub jobs: BTreeMap<String, JobState>,
    pub resources: BTreeMap<String, ResourceState>,
    pub families: BTreeMap<String, Delay>,
    pub focused: BTreeMap<String, FocusState>,
    pub focused_families: BTreeMap<String, FocusFamilyState>,
}
pub struct ScheduleUpdate {
    pub clock: ScheduleClock,
    pub job: Option<(String, JobState)>,
    pub resource: (String, ResourceState),
    pub family: Option<(String, Delay)>,
    pub focused: Option<FocusMutation>,
    pub focused_family: Option<FocusFamilyMutation>,
}

pub fn valid_attempt(capture: &CaptureIdentity) -> bool {
    identifier(&capture.observation_id)
        && capture.revision.as_ref().is_some_and(|revision| {
            identifier(&revision.outbox_id)
                && [&revision.owner_epoch, &revision.sequence]
                    .into_iter()
                    .all(|value| value.parse::<u64>().is_ok_and(|parsed| parsed > 0 && parsed.to_string() == *value))
        })
}
pub fn valid_wall(wall: DateTime<Utc>) -> bool {
    (1970..=9999).contains(&wall.year())
}
