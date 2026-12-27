//! Compact scheduler metadata references one immutable, independently validated diagnostic intent.

use super::{pressure::whose_question, *};
use chrono::{DateTime, Utc};
use std::cmp::Reverse;

pub fn focused_job<D>(
    intent: IntentIdentity<'_>,
    target: &collector_fleet::FleetTarget<D>,
    cooldown_seconds: u32,
    live: Option<LiveRequest>,
) -> Result<FocusedJob> {
    if target.subject != intent.subject {
        return Err(locate_error!(state_failed()));
    }
    let job = FocusedJob {
        key: intent.key,
        episode_id: intent.episode_id.into(),
        episode_stage_key: intent.episode_stage_key,
        recipe_id: intent.recipe_id.into(),
        recipe_version: intent.recipe_version,
        target: target.id.clone(),
        connection: target.connection.clone(),
        subject: target.subject.clone(),
        resource: target.admission_group.clone(),
        family: focus_family_key(&target.id, intent.recipe_id)?,
        budget: intent.budget.clone(),
        cooldown_seconds,
        live,
        refused_before: false,
    };
    if !job.is_valid() {
        return Err(locate_error!(state_failed()));
    }
    Ok(job)
}

#[derive(Clone)]
pub enum Work<N> {
    Scheduled(Job<N>),
    Focused(FocusedJob),
}
impl<N> Work<N> {
    pub fn key(&self) -> WorkKey {
        match self {
            Self::Scheduled(job) => WorkKey::Scheduled { key: job.key.clone() },
            Self::Focused(job) => WorkKey::Focused { key: job.key.clone() },
        }
    }
    pub(super) fn resource(&self) -> &str {
        match self {
            Self::Scheduled(job) => &job.resource,
            Self::Focused(job) => &job.resource,
        }
    }
    pub(super) fn reservation(&self) -> Duration {
        let budget = match self {
            Self::Scheduled(job) => &job.schedule.budget,
            Self::Focused(job) => &job.budget,
        };
        native_reservation(budget)
    }
}

#[derive(Clone)]
pub(super) struct FocusedAdmission {
    pub job: FocusedJob,
    pub due: Duration,
    pub attempts: u32,
    pub failures: u32,
    pub turn: u64,
    pub status: FocusStatus,
    pub asked: bool,
    pub last_attempt: Option<CaptureIdentity>,
    pub source_work: SourceWorkState,
    /// Its last admission expired before it could be asked. Not saved.
    pub has_expired: bool,
}
impl FocusedAdmission {
    /// The request that this is the first question of its kind about. A retry has had its chance.
    pub fn live(&self) -> Option<&LiveRequest> {
        self.job.live.as_ref().filter(|_| !self.asked)
    }
}

/// Equally urgent questions rotate between pools, then between the databases of a pool.
/// The first question there is chosen by its evidence alone. Later ones start just past
/// the last database served and wrap around after the last eligible database.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct DatabaseTurn<'a> {
    last_in_pool: Reverse<Option<u64>>,
    ahead: bool,
    next: Reverse<Option<&'a str>>,
}

impl<'a> DatabaseTurn<'a> {
    fn after(last: Option<&QuestionTurn>, target: &'a str) -> Self {
        Self {
            last_in_pool: Reverse(last.map(|last| last.turn)),
            ahead: last.is_some_and(|last| target > last.target.as_str()),
            next: Reverse(last.map(|_| target)),
        }
    }
}

/// Choose the kind of evidence that expires first, then a database, then a request within it.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum QuestionOrder<'a> {
    Other(Reverse<bool>, DatabaseTurn<'a>),
    /// The same question has been asked about another request that runs the same statement.
    Known(DatabaseTurn<'a>, Reverse<DateTime<Utc>>),
    /// The request that has run longest. It is the most likely to be there still when its turn comes.
    Runs(DatabaseTurn<'a>, Reverse<DateTime<Utc>>),
    /// The newest wait, because it can be over in seconds.
    Waits(DatabaseTurn<'a>, DateTime<Utc>),
}

/// The questions about live requests go first, then every other one in turn, and last what the server refused before.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Precedence<'a> {
    order: QuestionOrder<'a>,
    refused_before: Reverse<bool>,
    turn: Reverse<u64>,
}

#[derive(Clone)]
pub(super) struct FocusFamilyAdmission {
    pub target: String,
    pub recipe_id: String,
    pub cooldown_seconds: u32,
    pub due: Duration,
    /// For a question that hurries.
    pub first_due: Duration,
}

pub enum FocusEnrollment {
    Existing { key: String },
    Capacity,
    Enqueued(Box<ScheduleUpdate>),
}

pub struct FocusedRuntimeState {
    pub job: FocusedJob,
    pub status: FocusStatus,
    pub source_work: SourceWorkState,
}

pub(super) struct FocusCompletion {
    pub pending: FocusedAdmission,
    pub resource: ResourceAdmission,
    pub family: FocusFamilyAdmission,
}

impl<N: Clone + Eq> Scheduler<N> {
    pub(super) fn precedence<'a>(&self, pending: &'a FocusedAdmission, now: Duration) -> Precedence<'a> {
        let job = &pending.job;
        let last = self.resources.get(&job.resource).and_then(|pool| pool.last_question.as_ref());
        let database = DatabaseTurn::after(last, &job.target);
        let refused_before = Reverse(job.refused_before);
        let order = match pending.live() {
            None => QuestionOrder::Other(refused_before, database),
            Some(live) => match live.runs_since {
                None => QuestionOrder::Waits(database, live.first_seen_at),
                Some(since) if self.is_known(pending, live, now) => QuestionOrder::Known(database, Reverse(since)),
                Some(since) => QuestionOrder::Runs(database, Reverse(since)),
            },
        };
        Precedence { order, refused_before, turn: Reverse(pending.turn) }
    }
    /// The next question of this kind goes to a statement that nobody has looked at.
    pub(super) fn answered_about(&mut self, key: &str, outcome: &Outcome, now: Duration) {
        let Some(job) = self.focused.get(key).map(|pending| &pending.job) else { return };
        let statement = job.live.as_ref().and_then(|live| live.statement.clone());
        if let (Outcome::FocusedComplete { .. }, Some(statement)) = (outcome, statement) {
            let about = (job.family.clone(), statement);
            self.statements.retain(|_, at| now < at.saturating_add(cadence::STATEMENT_KNOWN_FOR));
            self.statements.insert(about, now);
        }
    }
    fn is_known(&self, pending: &FocusedAdmission, live: &LiveRequest, now: Duration) -> bool {
        let answered = live
            .statement
            .as_ref()
            .and_then(|statement| self.statements.get(&(pending.job.family.clone(), statement.clone())));
        answered.is_some_and(|at| now < at.saturating_add(cadence::STATEMENT_KNOWN_FOR))
    }
    pub fn focused_state(&self, key: &str) -> Option<FocusedRuntimeState> {
        self.focused.get(key).map(|pending| FocusedRuntimeState {
            job: pending.job.clone(),
            status: pending.status.clone(),
            source_work: if pending.status == FocusStatus::Admitted {
                SourceWorkState::Active
            } else {
                pending.source_work
            },
        })
    }
    pub fn focused_keys(&self) -> Vec<String> {
        self.focused.keys().cloned().collect()
    }
    pub fn focused_family_keys(&self) -> Vec<String> {
        self.focused_families.keys().cloned().collect()
    }

    /// Enrollment changes only admission metadata. The caller atomically stores the canonical intent with this update.
    pub fn enqueue_focus(&mut self, job: FocusedJob, now: Duration, wall: DateTime<Utc>) -> Result<FocusEnrollment> {
        self.require_idle()?;
        if !job.is_valid() || !self.matches_route(&job) {
            return Err(locate_error!(state_failed()));
        }
        if let Some(existing) = self.focused.get(&job.key) {
            return if existing.job == job {
                Ok(FocusEnrollment::Existing { key: job.key })
            } else {
                Err(locate_error!(state_failed()))
            };
        }
        // An incident has one question in work at a time. One that has its result only waits for the archive.
        if let Some(existing) = self.focused.values().find(|pending| {
            pending.job.episode_stage_key == job.episode_stage_key
                || pending.job.episode_id == job.episode_id && !pending.status.is_completed()
        }) {
            return Ok(FocusEnrollment::Existing { key: existing.job.key.clone() });
        }
        if self.focused.len() >= MAX_FOCUSED_JOBS
            || (!self.focused_families.contains_key(&job.family) && self.focused_families.len() >= MAX_FOCUSED_FAMILIES)
        {
            return Ok(FocusEnrollment::Capacity);
        }
        let next_sequence = self.sequence.checked_add(1).ok_or_else(|| locate_error!(state_failed()))?;
        let mut family = self.focused_families.get(&job.family).cloned().unwrap_or_else(|| FocusFamilyAdmission {
            target: job.target.clone(),
            recipe_id: job.recipe_id.clone(),
            cooldown_seconds: job.cooldown_seconds,
            due: now,
            first_due: now,
        });
        family.cooldown_seconds = family.cooldown_seconds.max(job.cooldown_seconds);
        let pending = FocusedAdmission {
            job,
            due: now,
            attempts: 0,
            failures: 0,
            turn: self.sequence,
            status: FocusStatus::Pending,
            asked: false,
            last_attempt: None,
            source_work: SourceWorkState::NotStarted,
            has_expired: false,
        };
        // Build before mutating; an invalid wall clock or overflowing revision cannot leave half an enrollment.
        let mut update = self.focus_update(&pending, &family, self.resource_for(&pending.job.resource)?, now, wall)?;
        update.clock.sequence = next_sequence;
        update.focused = Some(FocusMutation::Insert {
            key: pending.job.key.clone(),
            state: checkpoint::focus_state(&pending, now, update.clock.wall)?,
        });
        self.sequence = next_sequence;
        self.focused_families.insert(pending.job.family.clone(), family);
        self.focused.insert(pending.job.key.clone(), pending);
        Ok(FocusEnrollment::Enqueued(Box::new(update)))
    }

    /// The caller proves this stage is no longer needed; its source owner must already have settled native work.
    pub fn cancel_focused(&mut self, key: &str, now: Duration, wall: DateTime<Utc>) -> Result<ScheduleUpdate> {
        self.require_idle()?;
        let pending = self.focused.get(key).ok_or_else(|| locate_error!(state_failed()))?;
        if pending.status != FocusStatus::Pending
            || !matches!(pending.source_work, SourceWorkState::NotStarted | SourceWorkState::Quiescent)
        {
            return Err(locate_error!(state_failed()));
        }
        self.remove_focus(key, now, wall)
    }

    /// The caller authenticates an already-consumed, durably quiescent result and its exact saved intent.
    /// Reconciliation settles only this historical admission; it grants no native work or source-gate release.
    pub fn reconcile_completed_focus(
        &mut self,
        key: &str,
        result: &DiagnosticCaptureRef,
        now: Duration,
        wall: DateTime<Utc>,
    ) -> Result<ScheduleUpdate> {
        self.require_idle()?;
        let mut pending = self.focused.get(key).cloned().ok_or_else(|| locate_error!(state_failed()))?;
        if !result.is_valid()
            || pending.status != FocusStatus::Pending
            || pending.attempts == 0
            || !matches!(pending.source_work, SourceWorkState::Quiescent | SourceWorkState::Unconfirmed)
        {
            return Err(locate_error!(state_failed()));
        }
        pending.status = FocusStatus::Completed { result: result.clone() };
        pending.failures = 0;
        pending.last_attempt = Some(result.capture.clone());
        pending.source_work = SourceWorkState::Quiescent;
        let mut update = self.focus_update(
            &pending,
            self.focused_families.get(&pending.job.family).ok_or_else(|| locate_error!(state_failed()))?,
            self.resources.get(&pending.job.resource).ok_or_else(|| locate_error!(state_failed()))?,
            now,
            wall,
        )?;
        self.advance_metadata_sequence(&mut update)?;
        self.focused.insert(key.into(), pending);
        Ok(update)
    }

    /// The caller authenticates result consumption and parent-pin settlement before retirement.
    pub fn retire_focused(&mut self, key: &str, now: Duration, wall: DateTime<Utc>) -> Result<ScheduleUpdate> {
        self.require_idle()?;
        if !matches!(self.focused.get(key).map(|pending| &pending.status), Some(FocusStatus::Completed { .. })) {
            return Err(locate_error!(state_failed()));
        }
        self.remove_focus(key, now, wall)
    }

    /// Family cooldown survives job removal; only an expired, unreferenced family can be collected.
    pub fn retire_focused_family(
        &mut self,
        key: &str,
        now: Duration,
        wall: DateTime<Utc>,
    ) -> Result<Option<ScheduleUpdate>> {
        self.require_idle()?;
        let Some(family) = self.focused_families.get(key) else { return Ok(None) };
        if family.due.max(family.first_due) > now || self.focused.values().any(|pending| pending.job.family == key) {
            return Ok(None);
        }
        let route = self.routes.get(&family.target).ok_or_else(|| locate_error!(state_failed()))?;
        let mut update = self.metadata_update(&route.resource, now, wall)?;
        update.focused_family = Some(FocusFamilyMutation::Remove { key: key.into() });
        self.advance_metadata_sequence(&mut update)?;
        self.focused_families.remove(key);
        Ok(Some(update))
    }

    fn remove_focus(&mut self, key: &str, now: Duration, wall: DateTime<Utc>) -> Result<ScheduleUpdate> {
        let pending = self.focused.get(key).ok_or_else(|| locate_error!(state_failed()))?;
        let mut update = self.metadata_update(&pending.job.resource, now, wall)?;
        update.focused = Some(FocusMutation::Remove { key: key.into() });
        self.advance_metadata_sequence(&mut update)?;
        self.focused.remove(key);
        Ok(update)
    }

    fn advance_metadata_sequence(&mut self, update: &mut ScheduleUpdate) -> Result<()> {
        let next = self.sequence.checked_add(1).ok_or_else(|| locate_error!(state_failed()))?;
        update.clock.sequence = next;
        self.sequence = next;
        Ok(())
    }

    fn require_idle(&self) -> Result<()> {
        if self.active.is_some()
            || self.clock.as_ref().is_none_or(|clock| clock.pending_job.is_some() || clock.sequence != self.sequence)
        {
            return Err(locate_error!(state_failed()));
        }
        Ok(())
    }
    pub(super) fn matches_route(&self, job: &FocusedJob) -> bool {
        self.routes.get(&job.target).is_some_and(|route| {
            route.connection == job.connection && route.subject == job.subject && route.resource == job.resource
        })
    }
    /// While a load is too high that it adds to, a question about a live request waits like every other one.
    pub(super) fn may_hurry(&self, pending: &FocusedAdmission) -> bool {
        let pool = self.resources.get(&pending.job.resource);
        pending.live().is_some() && pool.is_none_or(|pool| !pool.pressure.is_high(self.asked(&pending.job)))
    }
    pub(super) fn focus_ready_at(&self, pending: &FocusedAdmission) -> Duration {
        self.question_held_until(pending).max(self.pool_ready_for_question(pending))
    }
    /// Without the rest of its pool.
    fn question_held_until(&self, pending: &FocusedAdmission) -> Duration {
        let first = self.may_hurry(pending);
        let pool = self.resources.get(&pending.job.resource);
        let family = self.focused_families.get(&pending.job.family);
        pending
            .due
            .max(pool.map_or(Duration::ZERO, |state| state.pressure.rests_until(self.asked(&pending.job))))
            .max(self.silent.rests_until(&pending.job.resource, &pending.job.connection))
            .max(family.map_or(Duration::ZERO, |family| if first { family.first_due } else { family.due }))
    }
    /// What a poll has just found can be over in seconds, and a poll without cached plans asks for a rest of ten and more.
    /// So the first question about it only waits as long as another poll would, and the pool rests for the rest of the
    /// time after it.
    fn pool_ready_for_question(&self, pending: &FocusedAdmission) -> Duration {
        self.resources.get(&pending.job.resource).map_or(Duration::ZERO, |state| {
            match ScheduleClass::bounded(&pending.job.budget) {
                true if self.follows_its_poll(pending) => state.poll_due.max(state.question_rests_until),
                true if self.may_hurry(pending) => state.batch_due,
                true => state.focus_due,
                false => state.due,
            }
        })
    }
    pub(super) fn rest_before_question(&self, pending: &FocusedAdmission, postponed: Duration) -> Option<PoolRest> {
        let pool = self.resources.get(&pending.job.resource)?;
        pool.rest_between(self.question_held_until(pending), self.pool_ready_for_question(pending), postponed)
    }
    pub(super) fn focus_completion(
        &self,
        key: &str,
        now: Duration,
        outcome: &Outcome,
        cost: ReadCost,
        load: &LoadCheck,
    ) -> Result<FocusCompletion> {
        let mut pending = self.focused.get(key).cloned().ok_or_else(|| locate_error!(state_failed()))?;
        match outcome {
            Outcome::FocusedComplete { result } if result.is_valid() => {
                pending.status = FocusStatus::Completed { result: result.clone() };
                pending.last_attempt = Some(result.capture.clone());
                pending.source_work = SourceWorkState::Quiescent;
            }
            Outcome::FocusedRetry {
                reason:
                    FocusRetry::LocalFailure
                    | FocusRetry::Stopped
                    | FocusRetry::Unanswered
                    | FocusRetry::NoConnection
                    | FocusRetry::DatabaseUnavailable,
                source_work: SourceWorkState::Unconfirmed,
                ..
            } => {
                return Err(locate_error!(state_failed()));
            }
            Outcome::FocusedRetry { attempt, source_work, .. }
                if *source_work != SourceWorkState::Active && attempt.as_ref().is_none_or(valid_attempt) =>
            {
                pending.status = FocusStatus::Pending;
                pending.last_attempt = attempt.clone();
                // A later metadata-only rejection does not establish closure of an older uncertain native owner.
                if *source_work != SourceWorkState::NotStarted || pending.source_work != SourceWorkState::Unconfirmed {
                    pending.source_work = *source_work;
                }
            }
            Outcome::Failed | Outcome::Pressure | Outcome::More | Outcome::NotReady => {
                pending.status = FocusStatus::Pending;
                pending.last_attempt = None;
                pending.source_work = SourceWorkState::Unconfirmed;
            }
            _ => return Err(locate_error!(state_failed())),
        }
        pending.attempts = pending.attempts.checked_add(1).ok_or_else(|| locate_error!(state_failed()))?;
        // A focused retry never attests to the successful periodic discovery represented by More.
        let kind = if matches!(outcome, Outcome::More) { OutcomeKind::NotReady } else { outcome.kind() };
        pending.failures = kind.failures_after(outcome.had_login(), pending.failures)?;
        let mut family =
            self.focused_families.get(&pending.job.family).cloned().ok_or_else(|| locate_error!(state_failed()))?;
        family.cooldown_seconds = family.cooldown_seconds.max(pending.job.cooldown_seconds);
        let after = |rest| now.checked_add(rest).ok_or_else(|| locate_error!(state_failed()));
        let live = pending.job.live.is_some();
        let reached = !kind.sent_nothing() && !matches!(kind, OutcomeKind::Pressure);
        let expires_again = pending.has_expired;
        pending.has_expired = matches!(kind, OutcomeKind::AdmissionExpired);
        pending.asked |= reached;
        match kind {
            // It waits for room or for the load, so its database owes no rest of its own and it stays a first question.
            OutcomeKind::NoRoom | OutcomeKind::Pressure => {}
            OutcomeKind::AdmissionExpired if !expires_again => pending.due = now,
            // The request may still be there in a minute, but hardly in fifteen.
            _ if live || matches!(kind, OutcomeKind::Withheld | OutcomeKind::AdmissionExpired) => {
                pending.due = after(Duration::from_secs(u64::from(family.cooldown_seconds)))?
            }
            _ => {
                pending.due = after(failure_delay(family.cooldown_seconds, pending.failures))?;
                family.due = family.due.max(pending.due);
            }
        }
        if reached {
            family.due = family.due.max(pending.due);
            family.first_due = after(cadence::FIRST_FOLLOWUP_REST)?;
        }
        let postponed = self.active.as_ref().map_or(Duration::ZERO, |work| work.postponed);
        let asked = AskedDatabase::by_question(&pending.job, outcome);
        let for_pool = self.silent.for_pool(kind, asked);
        let mut resource = self.resource_completion(
            &pending.job.resource,
            now,
            for_pool,
            cadence::Spacing::focused(&pending.job.budget, self.elapsed(now)?, cost, postponed),
            native_reservation(&pending.job.budget),
            false,
        )?;
        // A refused question has had its turn as well, or it would go before every poll that waited for the same load.
        if !kind.sent_nothing() {
            resource.last_reads.asked(now.saturating_sub(self.elapsed(now)?));
            resource.last_question = Some(QuestionTurn { target: pending.job.target.clone(), turn: pending.turn });
            resource.question_rests_until = resource.batch_due;
        }
        if reached || matches!(kind, OutcomeKind::Pressure) {
            resource.refused_question = !reached;
        }
        resource.learn(kind, load, self.asked(&pending.job), now);
        Ok(FocusCompletion { pending, resource, family })
    }
    pub(super) fn finish_focus(
        &mut self,
        key: &str,
        now: Duration,
        outcome: &Outcome,
        cost: ReadCost,
        load: &LoadCheck,
    ) -> Result<()> {
        let completion = self.focus_completion(key, now, outcome, cost, load)?;
        self.silent.learn(outcome.kind(), AskedDatabase::by_question(&completion.pending.job, outcome), now);
        self.question_looks.entry(whose_question(&completion.pending.job)).or_default().learn(load);
        self.resources.insert(completion.pending.job.resource.clone(), completion.resource);
        self.focused_families.insert(completion.pending.job.family.clone(), completion.family);
        self.focused.insert(key.into(), completion.pending);
        Ok(())
    }
    fn resource_for(&self, key: &str) -> Result<&ResourceAdmission> {
        self.resources.get(key).ok_or_else(|| locate_error!(state_failed()))
    }
}
