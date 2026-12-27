//! Restore the exact configured periodic membership and bounded one-off working set without earning uncertain downtime.

use super::checkpoint::{maximum_focus_delay, maximum_job_delay};
use super::*;
use chrono::{DateTime, Utc};
use culprit_protocol::{FleetScheduleRetry, collector_fleet::MAX_FLEET_TARGETS};
use std::collections::BTreeSet;

#[derive(Default)]
struct ResourceLimit {
    reservation: Duration,
    attempts: u64,
}
impl ResourceLimit {
    fn include(&mut self, attempts: u32, reservation: Duration) -> Result<()> {
        self.attempts = self.attempts.checked_add(u64::from(attempts)).ok_or_else(|| locate_error!(state_failed()))?;
        if attempts > 0 {
            self.reservation = self.reservation.max(reservation);
        }
        Ok(())
    }
}

impl<N: Clone + Eq> Scheduler<N> {
    /// A retry holds the shared family timer, even when history has separate
    /// current and backfill lanes. A lane's private deadline cannot defer its sibling.
    /// A read that waits for a load hasn't failed, but nobody expects it earlier either.
    pub fn visit_restored_retries(
        &self,
        now: Duration,
        mut visit: impl FnMut(FleetScheduleRetry<'_>) -> Result<()>,
    ) -> Result<()> {
        let mut reported = BTreeSet::new();
        for pending in &self.jobs {
            let job = &pending.job;
            let retry = self.families.get(&job.family).filter(|_| pending.failures > 0).copied().unwrap_or_default();
            let due = retry.max(self.load_allows_at(pending));
            if due > now && reported.insert(&job.family) {
                visit(FleetScheduleRetry {
                    target: &job.target,
                    schedule: &job.schedule.id,
                    connection: &job.connection,
                    remaining: due - now,
                })?;
            }
        }
        Ok(())
    }

    pub fn restore(&mut self, state: ScheduleState, now: Duration, wall: DateTime<Utc>) -> Result<()> {
        if self.clock.is_some()
            || self.active.is_some()
            || !valid_wall(wall)
            || !valid_wall(state.clock.wall)
            || state.jobs.len() != self.jobs.len()
            || state.jobs.len() > MAX_SCHEDULED_JOBS
            || state.resources.keys().ne(self.resources.keys())
            || state.resources.len() > MAX_FLEET_TARGETS
            || state.families.keys().ne(self.families.keys())
            || state.families.len() > MAX_SCHEDULE_FAMILIES
            || state.focused.len() > MAX_FOCUSED_JOBS
            || state.focused_families.len() > MAX_FOCUSED_FAMILIES
        {
            return Err(locate_error!(state_failed()));
        }
        let interrupted = self.interrupted_work(&state)?;
        let mut turns = BTreeSet::new();
        let mut resource_limits: BTreeMap<String, ResourceLimit> =
            self.resources.keys().map(|key| (key.clone(), ResourceLimit::default())).collect();
        let mut family_limits: BTreeMap<String, Duration> = BTreeMap::new();
        let mut jobs = self.jobs.clone();
        for pending in &mut jobs {
            let saved = state.jobs.get(&pending.job.key).ok_or_else(|| locate_error!(state_failed()))?;
            validate_turn(saved.turn, &state.clock, &mut turns)?;
            let early_by = Duration::from_millis(saved.early_by_ms);
            if saved.failures > saved.attempts
                || !pending.can_be_early_by(early_by, saved.failures)
                || (saved.continuation.is_some() && (saved.attempts == 0 || !pending.supports_continuation()))
            {
                return Err(locate_error!(state_failed()));
            }
            let pending_native = matches!(&interrupted, Some(Work::Scheduled(job)) if job.key == pending.job.key);
            (pending.due, pending.protected_deadline) = saved.restore_deadlines(
                &state.clock,
                now,
                wall,
                pending_native,
                maximum_job_delay(&pending.job),
                catalog::grace(&pending.job.schedule),
            )?;
            pending.late_by = saved.delay.late_by(&state.clock);
            pending.attempts = saved.attempts;
            pending.failures = saved.failures;
            pending.early_by = early_by;
            pending.continuation = saved.continuation;
            pending.turn = saved.turn;
            pending.has_load_check = saved.has_load_check;
            pending.took = saved.took_ms.map(Duration::from_millis);
            resource_limits
                .get_mut(&pending.job.resource)
                .ok_or_else(|| locate_error!(state_failed()))?
                .include(saved.attempts, native_reservation(&pending.job.schedule.budget))?;
            family_limits
                .entry(pending.job.family.clone())
                .and_modify(|limit| *limit = (*limit).max(maximum_job_delay(&pending.job)))
                .or_insert_with(|| maximum_job_delay(&pending.job));
        }
        let focused_families = self.restore_focus_families(&state, interrupted.as_ref(), now, wall)?;
        let focused =
            self.restore_focus_jobs(&state, &focused_families, &mut resource_limits, &mut turns, now, wall)?;
        let resources = restore_resources(&state, &resource_limits, &self.routes, interrupted.as_ref(), now, wall)?;
        let mut families = BTreeMap::new();
        for (key, saved) in &state.families {
            let maximum = family_limits.get(key).copied().ok_or_else(|| locate_error!(state_failed()))?;
            let pending = matches!(&interrupted, Some(Work::Scheduled(job)) if job.family == *key);
            families.insert(key.clone(), saved.restore(&state.clock, now, wall, maximum, pending)?);
        }
        self.jobs = jobs;
        self.resources = resources;
        self.families = families;
        self.focused = focused;
        self.focused_families = focused_families;
        self.sequence = state.clock.sequence;
        self.completed = state.clock.pending_job.clone();
        self.clock = Some(state.clock);
        Ok(())
    }

    /// A read that comes more often than it did when this was saved doesn't wait for longer than its new period allows. A
    /// longer wait than that is refused as damage when the schedule is restored.
    pub fn shorten(&self, saved: &mut ScheduleState) -> Result<()> {
        for pending in &self.jobs {
            let Some(state) = saved.jobs.get_mut(&pending.job.key) else { continue };
            let longest = maximum_job_delay(&pending.job);
            state.fit(longest, catalog::grace(&pending.job.schedule));
            state.early_by_ms = state.early_by_ms.min(Delay::remaining_ms(pending.usual_wait(), Duration::ZERO)?);
            if let Some(family) = saved.families.get_mut(&pending.job.family) {
                *family = family.at_most(longest);
            }
        }
        Ok(())
    }

    fn interrupted_work(&self, state: &ScheduleState) -> Result<Option<Work<N>>> {
        match &state.clock.pending_job {
            Some(WorkKey::Scheduled { key }) => {
                let index = self.static_index(key)?;
                let saved = state.jobs.get(key).ok_or_else(|| locate_error!(state_failed()))?;
                if saved.attempts == 0 || saved.failures == 0 || saved.turn.checked_add(1) != Some(state.clock.sequence)
                {
                    return Err(locate_error!(state_failed()));
                }
                Ok(Some(Work::Scheduled(self.jobs[index].job.clone())))
            }
            Some(WorkKey::Focused { key }) => {
                let saved = state.focused.get(key).ok_or_else(|| locate_error!(state_failed()))?;
                if !saved.is_valid()
                    || saved.status != FocusStatus::Admitted
                    || saved.turn.checked_add(1) != Some(state.clock.sequence)
                {
                    return Err(locate_error!(state_failed()));
                }
                Ok(Some(Work::Focused(saved.job.clone())))
            }
            None => Ok(None),
        }
    }

    fn restore_focus_families(
        &self,
        state: &ScheduleState,
        interrupted: Option<&Work<N>>,
        now: Duration,
        wall: DateTime<Utc>,
    ) -> Result<BTreeMap<String, FocusFamilyAdmission>> {
        state
            .focused_families
            .iter()
            .map(|(key, saved)| {
                if !saved.is_valid() || saved.key()? != *key || !self.routes.contains_key(&saved.target) {
                    return Err(locate_error!(state_failed()));
                }
                let pending = matches!(interrupted, Some(Work::Focused(job)) if job.family == *key);
                let maximum = maximum_focus_delay(saved.cooldown_seconds);
                let restore = |delay: &Delay| delay.restore(&state.clock, now, wall, maximum, pending);
                Ok((
                    key.clone(),
                    FocusFamilyAdmission {
                        target: saved.target.clone(),
                        recipe_id: saved.recipe_id.clone(),
                        cooldown_seconds: saved.cooldown_seconds,
                        due: restore(&saved.delay)?,
                        first_due: restore(&saved.first_delay)?,
                    },
                ))
            })
            .collect()
    }

    fn restore_focus_jobs(
        &self,
        state: &ScheduleState,
        families: &BTreeMap<String, FocusFamilyAdmission>,
        resources: &mut BTreeMap<String, ResourceLimit>,
        turns: &mut BTreeSet<u64>,
        now: Duration,
        wall: DateTime<Utc>,
    ) -> Result<BTreeMap<String, FocusedAdmission>> {
        let mut episodes = BTreeSet::new();
        let mut stages = BTreeSet::new();
        let mut result = BTreeMap::new();
        for (key, saved) in &state.focused {
            if !saved.is_valid()
                || saved.job.key != *key
                || !self.matches_route(&saved.job)
                || !saved.status.is_completed() && !episodes.insert(saved.job.episode_id.clone())
                || !stages.insert(saved.job.episode_stage_key.clone())
            {
                return Err(locate_error!(state_failed()));
            }
            validate_turn(saved.turn, &state.clock, turns)?;
            let pending = matches!(&state.clock.pending_job, Some(WorkKey::Focused { key: pending }) if pending == key);
            if (saved.status == FocusStatus::Admitted) != pending {
                return Err(locate_error!(state_failed()));
            }
            let family = families.get(&saved.job.family).ok_or_else(|| locate_error!(state_failed()))?;
            if family.target != saved.job.target
                || family.recipe_id != saved.job.recipe_id
                || family.cooldown_seconds < saved.job.cooldown_seconds
            {
                return Err(locate_error!(state_failed()));
            }
            let due =
                saved.delay.restore(&state.clock, now, wall, maximum_focus_delay(family.cooldown_seconds), pending)?;
            resources
                .get_mut(&saved.job.resource)
                .ok_or_else(|| locate_error!(state_failed()))?
                .include(saved.attempts, native_reservation(&saved.job.budget))?;
            result.insert(
                key.clone(),
                FocusedAdmission {
                    job: saved.job.clone(),
                    due,
                    attempts: saved.attempts,
                    failures: saved.failures,
                    turn: saved.turn,
                    status: if pending { FocusStatus::Pending } else { saved.status.clone() },
                    asked: saved.asked,
                    last_attempt: saved.last_attempt.clone(),
                    source_work: if pending { SourceWorkState::Unconfirmed } else { saved.source_work },
                    has_expired: false,
                },
            );
        }
        Ok(result)
    }
}

fn restore_resources<N>(
    state: &ScheduleState,
    limits: &BTreeMap<String, ResourceLimit>,
    routes: &BTreeMap<String, Route>,
    interrupted: Option<&Work<N>>,
    now: Duration,
    wall: DateTime<Utc>,
) -> Result<BTreeMap<String, ResourceAdmission>> {
    state
        .resources
        .iter()
        .map(|(key, saved)| {
            let limit = limits.get(key).ok_or_else(|| locate_error!(state_failed()))?;
            let reservation = Duration::from_millis(saved.max_reservation_ms);
            let max_reservation = if saved.attempts > 0 { reservation.max(limit.reservation) } else { reservation };
            let invalid_turn = saved.last_question.as_ref().is_some_and(|last| {
                last.turn >= state.clock.sequence || routes.get(&last.target).is_none_or(|route| route.resource != *key)
            });
            if invalid_turn
                || saved.attempts < limit.attempts
                || !saved.has_valid_rests()
                || max_reservation > native_reservation(&CollectionBudget::upper_limits())
                || (saved.attempts == 0) != reservation.is_zero()
            {
                return Err(locate_error!(state_failed()));
            }
            let pending = interrupted.is_some_and(|work| work.resource() == key);
            let deadlines =
                saved.restore_deadlines(&state.clock, now, wall, pending, max_reservation + MAX_FAILURE_DELAY)?;
            Ok((
                key.clone(),
                ResourceAdmission {
                    allowance: cadence::PoolAllowance::from_deadline(deadlines.repaid),
                    last_question: saved.last_question.clone(),
                    due: deadlines.heavy,
                    focus_due: deadlines.focus,
                    batch_due: deadlines.batch,
                    batch_reason: deadlines.batch_reason,
                    poll_due: deadlines.poll,
                    question_rests_until: deadlines.batch,
                    retry_due: deadlines.retry,
                    pressure: Pressure::restore(&saved.rests, now, |remaining_ms, maximum| {
                        saved.restore_rest(remaining_ms, &state.clock, now, wall, maximum)
                    })?,
                    attempts: saved.attempts,
                    max_reservation,
                    last_reads: LastReads::restore(&saved.waited, now),
                    refused_question: false,
                },
            ))
        })
        .collect()
}

fn validate_turn(turn: u64, clock: &ScheduleClock, seen: &mut BTreeSet<u64>) -> Result<()> {
    if turn >= clock.sequence || !seen.insert(turn) {
        return Err(locate_error!(state_failed()));
    }
    Ok(())
}
