//! Healthy estimates size the schedule. Only a settled step earns measured spacing.
//! Unfinished work always reserves the full start, timeout, shutdown and failure delay.
use super::{
    CollectionBudget, Duration, FleetSchedule, OutcomeKind, RESOURCE_GAP, ResourceAdmission, ScheduledCollection,
    state_failed,
};
use culprit_model::{Result, locate_error};

use culprit_admission::{pool_charge, rest_after};
use culprit_protocol::{RestReason, read_metrics::ReadCost};

const MIN_HEALTHY_GAP: Duration = Duration::from_secs(2);
const EXPECTED_STEP: Duration = Duration::from_secs(2);
const MAX_BATCH_MS: u32 = 30_000;
const MAX_POLL_STATEMENT_MS: u32 = 1_000;
const MAX_POLL_TOTAL_MS: u32 = 15_000;
/// A read that sends more statements is too much for each minute, so it waits with the background reads and loses its
/// precedence over them. The largest is MySQL's poll. It sends 16 while nobody waits, and this many if some sessions wait for a
/// table, others for a row and others for their client, and some of its answers lack something.
const MAX_POLL_QUERIES: u32 = 26;
pub(super) const CONTINUATION_DELAY: Duration = Duration::from_secs(30);
/// Between a follow-up in a database and the first question about a new incident of that kind. Chosen, not measured.
pub(super) const FIRST_FOLLOWUP_REST: Duration = Duration::from_secs(15);
/// After that, a statement that had an answer counts like one that nobody has looked at. Chosen, not measured.
pub(super) const STATEMENT_KNOWN_FOR: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::fleet) enum ScheduleClass {
    Incident,
    Background,
}

impl ScheduleClass {
    pub fn for_schedule<N>(schedule: &FleetSchedule<N>) -> Self {
        Self::for_read(&schedule.collection, &schedule.budget)
    }

    pub fn for_read<N>(collection: &ScheduledCollection<N>, budget: &CollectionBudget) -> Self {
        if matches!(collection, ScheduledCollection::Activity { .. } | ScheduledCollection::DeadlockHistory { .. })
            && budget.statement_timeout_ms <= MAX_POLL_STATEMENT_MS
            && budget.total_timeout_ms <= MAX_POLL_TOTAL_MS
            && budget.max_queries <= MAX_POLL_QUERIES
        {
            Self::Incident
        } else {
            Self::Background
        }
    }

    pub fn short_batch<N>(schedule: &FleetSchedule<N>) -> bool {
        Self::bounded(&schedule.budget)
    }

    pub(super) fn bounded(budget: &CollectionBudget) -> bool {
        budget.total_timeout_ms <= MAX_BATCH_MS
    }

    pub fn healthy_step<N>(schedule: &FleetSchedule<N>) -> Duration {
        EXPECTED_STEP.min(Duration::from_millis(u64::from(schedule.budget.total_timeout_ms)))
    }

    pub fn minimum_rest(budget: &CollectionBudget) -> Duration {
        if Self::bounded(budget) { MIN_HEALTHY_GAP } else { RESOURCE_GAP }
    }

    /// A long batch always needs a full gap after an investigation.
    pub(super) fn after_focus(self) -> Duration {
        match self {
            Self::Incident => MIN_HEALTHY_GAP,
            Self::Background => RESOURCE_GAP,
        }
    }

    pub fn poll_gap() -> Duration {
        MIN_HEALTHY_GAP
    }
}

/// One allowance per physical resource, independent of how many targets use it. A poll or its
/// first question may run before a previous rest ends. Nothing can borrow more than one resource
/// gap of measured work in advance. We only know the cost when the read ends, so the final read
/// can take the pool over the allowance by at most one bounded charge.
#[derive(Clone, Copy, Default)]
pub(super) struct PoolAllowance {
    repaid_at: Duration,
}

impl PoolAllowance {
    pub fn from_deadline(repaid_at: Duration) -> Self {
        Self { repaid_at }
    }

    pub fn repaid_at(self) -> Duration {
        self.repaid_at
    }

    pub fn ready_at(self) -> Duration {
        self.repaid_at.saturating_sub(RESOURCE_GAP)
    }

    /// Time spent waiting or doing a different read earns back time. A fixed cooldown or an
    /// already postponed rest isn't new work and must never be charged again.
    fn charge(&mut self, now: Duration, charge: Duration) -> Option<Duration> {
        self.repaid_at = now.max(self.repaid_at).checked_add(charge)?;
        Some(self.ready_at())
    }
}

pub(super) struct Spacing {
    charge: Duration,
    pub batch: Duration,
    /// What the length of `batch` comes from.
    pub reason: RestReason,
    pub focus: Duration,
    heavy: Duration,
    /// What was left of the rest before it when it started. It's added to each of these.
    postponed: Duration,
}

impl Spacing {
    pub fn periodic<N>(schedule: &FleetSchedule<N>, elapsed: Duration, cost: ReadCost) -> Self {
        let measured = Self::measured(&schedule.budget, elapsed, cost);
        let heavy = measured.batch.max(ScheduleClass::for_schedule(schedule).after_focus());
        Self { heavy, ..measured }
    }

    pub fn focused(budget: &CollectionBudget, elapsed: Duration, cost: ReadCost, postponed: Duration) -> Self {
        Self { focus: RESOURCE_GAP, heavy: RESOURCE_GAP, postponed, ..Self::measured(budget, elapsed, cost) }
    }

    /// The fixed floor spaces individual requests, even if their measured cost is lower.
    fn measured(budget: &CollectionBudget, elapsed: Duration, cost: ReadCost) -> Self {
        let least = (ScheduleClass::minimum_rest(budget), RestReason::Pause);
        let asked = rest_after(elapsed, cost);
        let (rest, reason) = if asked.0 > least.0 { asked } else { least };
        let batch = rest.min(RESOURCE_GAP);
        let charge = pool_charge(elapsed, cost).min(RESOURCE_GAP);
        Self { charge, batch, reason, focus: batch, heavy: batch, postponed: Duration::ZERO }
    }

    /// Name the largest part of the rest, including any rest left over from an earlier read.
    fn batch_reason(&self, minimum: Duration, allowance: Duration, previous: RestReason) -> RestReason {
        let delay = minimum.max(self.batch);
        if allowance > delay.saturating_add(self.postponed) {
            RestReason::PoolAllowance
        } else if self.postponed > delay {
            previous
        } else if self.batch > minimum {
            self.reason
        } else {
            RestReason::Pause
        }
    }
}

impl ResourceAdmission {
    /// Apply one charge. The allowance is a floor on every start time, never an extra
    /// cooldown added on top of a delay which already paid for the read.
    pub(super) fn rest_after_read(
        &mut self,
        now: Duration,
        outcome: OutcomeKind,
        spacing: Spacing,
        is_poll: bool,
    ) -> Result<()> {
        let allowed = self.allowance.charge(now, spacing.charge).ok_or_else(|| locate_error!(state_failed()))?;
        let poll = poll_delay(outcome, is_poll);
        self.poll_due = now.checked_add(poll).ok_or_else(|| locate_error!(state_failed()))?.max(allowed);
        let minimum = if matches!(outcome, OutcomeKind::Stopped) { RESOURCE_GAP } else { poll };
        let after = |delay: Duration| {
            now.checked_add(delay)
                .and_then(|at| at.checked_add(spacing.postponed))
                .map(|at| at.max(allowed))
                .ok_or_else(|| locate_error!(state_failed()))
        };
        let batch = minimum.max(spacing.batch);
        let focus = batch.max(spacing.focus);
        self.focus_due = self.focus_due.max(after(focus)?);
        self.due = self.due.max(after(focus.max(spacing.heavy))?);
        let due = after(batch)?;
        if due > self.batch_due {
            self.batch_reason = spacing.batch_reason(minimum, allowed.saturating_sub(now), self.batch_reason);
            self.batch_due = due;
        }
        Ok(())
    }
}

fn poll_delay(outcome: OutcomeKind, is_poll: bool) -> Duration {
    match outcome {
        // A failure confined to one read leaves its neighbours free after the ordinary rest.
        // A high load separately holds back work which contributes to it.
        OutcomeKind::Complete | OutcomeKind::LocalFailure | OutcomeKind::NotReady | OutcomeKind::Pressure => {
            ScheduleClass::poll_gap()
        }
        OutcomeKind::Stopped if !is_poll => ScheduleClass::poll_gap(),
        // Also what the state on disk says until the outcome is known.
        _ => RESOURCE_GAP,
    }
}
