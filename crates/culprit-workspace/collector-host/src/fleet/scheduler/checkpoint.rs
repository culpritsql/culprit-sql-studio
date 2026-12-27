//! Durable admission stores remaining monotonic delays, anchored to a bounded wall clock for restart only.

use super::*;
use crate::fleet::admission_state::{ResourceDeadlines, WaitedReads};
use chrono::{DateTime, Utc};

fn job_state<N>(job: &ScheduledJob<N>, now: Duration, wall: DateTime<Utc>) -> Result<JobState> {
    Ok(JobState {
        delay: Delay::new(job.due, now, wall)?,
        protected_deadline: Delay::new(job.protected_deadline, now, wall)?,
        continuation: job.continuation,
        attempts: job.attempts,
        failures: job.failures,
        early_by_ms: job.early_by.as_millis().try_into().map_err(|_| locate_error!(state_failed()))?,
        turn: job.turn,
        has_load_check: job.has_load_check,
        took_ms: job
            .took
            .map(|took| took.as_millis().try_into())
            .transpose()
            .map_err(|_| locate_error!(state_failed()))?,
    })
}
impl LastReads {
    fn waited(&self, now: Duration) -> Result<WaitedReads> {
        let age = |last: Moment| last.age(now).as_millis().try_into().map_err(|_| locate_error!(state_failed()));
        Ok(WaitedReads { query_history_ms: age(self.query_history)?, others_ms: age(self.others)? })
    }
    /// The time without a collector doesn't count, because the polls waited as well.
    pub(super) fn restore(waited: &WaitedReads, now: Duration) -> Self {
        let last = |waited_ms| Moment::ago(Duration::from_millis(waited_ms), now);
        Self { query_history: last(waited.query_history_ms), others: last(waited.others_ms), ..Self::default() }
    }
}
fn resource_state(resource: &ResourceAdmission, now: Duration, wall: DateTime<Utc>) -> Result<ResourceState> {
    let deadlines = ResourceDeadlines {
        repaid: resource.allowance.repaid_at(),
        heavy: resource.due,
        focus: resource.focus_due,
        batch: resource.batch_due,
        batch_reason: resource.batch_reason,
        poll: resource.poll_due,
        retry: resource.retry_due,
    };
    Ok(ResourceState {
        delays: deadlines.checkpoint(now, wall)?,
        rests: resource.pressure.state(now)?,
        waited: resource.last_reads.waited(now)?,
        last_question: resource.last_question.clone(),
        attempts: resource.attempts,
        max_reservation_ms: resource
            .max_reservation
            .as_millis()
            .try_into()
            .map_err(|_| locate_error!(state_failed()))?,
    })
}
pub(super) fn focus_state(focus: &FocusedAdmission, now: Duration, wall: DateTime<Utc>) -> Result<FocusState> {
    let state = FocusState {
        job: focus.job.clone(),
        delay: Delay::new(focus.due, now, wall)?,
        attempts: focus.attempts,
        failures: focus.failures,
        turn: focus.turn,
        status: focus.status.clone(),
        asked: focus.asked,
        last_attempt: focus.last_attempt.clone(),
        source_work: focus.source_work,
    };
    if !state.is_valid() {
        return Err(locate_error!(state_failed()));
    }
    Ok(state)
}
fn focus_family_state(family: &FocusFamilyAdmission, now: Duration, wall: DateTime<Utc>) -> Result<FocusFamilyState> {
    let state = FocusFamilyState {
        target: family.target.clone(),
        recipe_id: family.recipe_id.clone(),
        cooldown_seconds: family.cooldown_seconds,
        delay: Delay::new(family.due, now, wall)?,
        first_delay: Delay::new(family.first_due, now, wall)?,
    };
    if !state.is_valid() {
        return Err(locate_error!(state_failed()));
    }
    Ok(state)
}

impl<N: Clone + Eq> Scheduler<N> {
    pub fn initial_state(&mut self, now: Duration, wall: DateTime<Utc>) -> Result<ScheduleState> {
        if self.clock.is_some()
            || self.active.is_some()
            || !self.focused.is_empty()
            || !self.focused_families.is_empty()
        {
            return Err(locate_error!(state_failed()));
        }
        let clock = self.checkpoint_clock(wall, 0)?;
        Ok(ScheduleState {
            jobs: self
                .jobs
                .iter()
                .map(|pending| Ok((pending.job.key.clone(), job_state(pending, now, clock.wall)?)))
                .collect::<Result<_>>()?,
            resources: self
                .resources
                .iter()
                .map(|(key, resource)| Ok((key.clone(), resource_state(resource, now, clock.wall)?)))
                .collect::<Result<_>>()?,
            families: self
                .families
                .iter()
                .map(|(key, due)| Ok((key.clone(), Delay::new(*due, now, clock.wall)?)))
                .collect::<Result<_>>()?,
            focused: BTreeMap::new(),
            focused_families: BTreeMap::new(),
            clock,
        })
    }
    pub fn admission_checkpoint(&self, now: Duration, wall: DateTime<Utc>) -> Result<ScheduleUpdate> {
        let active = &self.active.as_ref().ok_or_else(|| locate_error!(state_failed()))?.key;
        let completion_at =
            now.checked_add(self.work(active)?.reservation()).ok_or_else(|| locate_error!(state_failed()))?;
        let mut update = match active {
            WorkKey::Scheduled { key } => {
                let (index, load) = (self.static_index(key)?, LoadCheck::default());
                let completion = self.completion(index, completion_at, &Outcome::Failed, ReadCost::default(), &load)?;
                self.static_update(&completion.job, &completion.resource, completion.family_due, now, wall)?
            }
            WorkKey::Focused { key } => {
                let load = LoadCheck::default();
                let mut completion =
                    self.focus_completion(key, completion_at, &Outcome::Failed, ReadCost::default(), &load)?;
                completion.pending.status = FocusStatus::Admitted;
                completion.pending.source_work = SourceWorkState::Active;
                self.focus_update(&completion.pending, &completion.family, &completion.resource, now, wall)?
            }
        };
        update.clock.pending_job = Some(active.clone());
        Ok(update)
    }
    /// Rebase the interrupted reservation durably before another admission can replace its marker.
    pub fn resumed_admission_checkpoint(&self, now: Duration, wall: DateTime<Utc>) -> Result<Option<ScheduleUpdate>> {
        match &self.clock.as_ref().ok_or_else(|| locate_error!(state_failed()))?.pending_job {
            Some(_) => self.completion_checkpoint(now, wall).map(Some),
            None => Ok(None),
        }
    }
    pub fn completion_checkpoint(&self, now: Duration, wall: DateTime<Utc>) -> Result<ScheduleUpdate> {
        if self.active.is_some() {
            return Err(locate_error!(state_failed()));
        }
        match self.completed.as_ref().ok_or_else(|| locate_error!(state_failed()))? {
            WorkKey::Scheduled { key } => {
                let pending = &self.jobs[self.static_index(key)?];
                self.static_update(
                    pending,
                    self.resources.get(&pending.job.resource).ok_or_else(|| locate_error!(state_failed()))?,
                    self.families.get(&pending.job.family).copied(),
                    now,
                    wall,
                )
            }
            WorkKey::Focused { key } => {
                let pending = self.focused.get(key).ok_or_else(|| locate_error!(state_failed()))?;
                self.focus_update(
                    pending,
                    self.focused_families.get(&pending.job.family).ok_or_else(|| locate_error!(state_failed()))?,
                    self.resources.get(&pending.job.resource).ok_or_else(|| locate_error!(state_failed()))?,
                    now,
                    wall,
                )
            }
        }
    }
    fn static_update(
        &self,
        pending: &ScheduledJob<N>,
        resource: &ResourceAdmission,
        family_due: Option<Duration>,
        now: Duration,
        wall: DateTime<Utc>,
    ) -> Result<ScheduleUpdate> {
        let mut update = self.metadata_update(&pending.job.resource, now, wall)?;
        update.job = Some((pending.job.key.clone(), job_state(pending, now, update.clock.wall)?));
        update.resource.1 = resource_state(resource, now, update.clock.wall)?;
        let due = family_due
            .or_else(|| self.families.get(&pending.job.family).copied())
            .ok_or_else(|| locate_error!(state_failed()))?;
        update.family = Some((pending.job.family.clone(), Delay::new(due, now, update.clock.wall)?));
        Ok(update)
    }
    pub(super) fn focus_update(
        &self,
        pending: &FocusedAdmission,
        family: &FocusFamilyAdmission,
        resource: &ResourceAdmission,
        now: Duration,
        wall: DateTime<Utc>,
    ) -> Result<ScheduleUpdate> {
        let mut update = self.metadata_update(&pending.job.resource, now, wall)?;
        update.resource.1 = resource_state(resource, now, update.clock.wall)?;
        update.focused = Some(FocusMutation::Update {
            key: pending.job.key.clone(),
            state: focus_state(pending, now, update.clock.wall)?,
        });
        update.focused_family = Some(FocusFamilyMutation::Upsert {
            key: pending.job.family.clone(),
            state: focus_family_state(family, now, update.clock.wall)?,
        });
        Ok(update)
    }
    pub(super) fn metadata_update(&self, resource: &str, now: Duration, wall: DateTime<Utc>) -> Result<ScheduleUpdate> {
        let previous = self.clock.as_ref().ok_or_else(|| locate_error!(state_failed()))?;
        let clock = self
            .checkpoint_clock(wall, previous.revision.checked_add(1).ok_or_else(|| locate_error!(state_failed()))?)?;
        Ok(ScheduleUpdate {
            job: None,
            resource: (
                resource.into(),
                resource_state(
                    self.resources.get(resource).ok_or_else(|| locate_error!(state_failed()))?,
                    now,
                    clock.wall,
                )?,
            ),
            family: None,
            focused: None,
            focused_family: None,
            clock,
        })
    }
    fn checkpoint_clock(&self, wall: DateTime<Utc>, revision: u64) -> Result<ScheduleClock> {
        if !valid_wall(wall) {
            return Err(locate_error!(state_failed()));
        }
        Ok(ScheduleClock {
            revision,
            sequence: self.sequence,
            wall: self.clock.as_ref().map_or(wall, |previous| wall.max(previous.wall)),
            pending_job: None,
        })
    }
    pub fn persisted(&mut self, clock: ScheduleClock) -> Result<()> {
        let wanted = self.clock.as_ref().map_or(Some(0), |previous| previous.revision.checked_add(1));
        if wanted != Some(clock.revision)
            || clock.sequence != self.sequence
            || !valid_wall(clock.wall)
            || self.clock.as_ref().is_some_and(|previous| clock.wall < previous.wall)
            || clock.pending_job.as_ref() != self.active.as_ref().map(|admission| &admission.key)
        {
            return Err(locate_error!(state_failed()));
        }
        self.clock = Some(clock);
        Ok(())
    }
}
/// How long the plan expects a read to need its database. A server that is slow to confirm a stop takes a few seconds
/// more, which only delays the next read.
pub(in crate::fleet) fn native_reservation(budget: &CollectionBudget) -> Duration {
    ADMISSION_START_WINDOW
        + Duration::from_millis(u64::from(budget.total_timeout_ms))
        + culprit_collector::capture::SOURCE_SHUTDOWN_TIMEOUT
}
pub(super) fn maximum_job_delay<N>(job: &Job<N>) -> Duration {
    native_reservation(&job.schedule.budget)
        + failure_delay(catalog::longest_period(&job.schedule), u32::MAX)
        + Duration::from_secs(u64::from(job.schedule.jitter_seconds))
}
pub(super) fn maximum_focus_delay(cooldown_seconds: u32) -> Duration {
    native_reservation(&CollectionBudget::upper_limits()) + failure_delay(cooldown_seconds, u32::MAX)
}
