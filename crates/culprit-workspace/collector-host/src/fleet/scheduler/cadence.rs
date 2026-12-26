//! Healthy estimates size the schedule. Only a settled step earns measured spacing.
//! Unfinished work always reserves the full start, timeout, shutdown and failure delay.
use super::{CollectionBudget, Duration, FleetSchedule, RESOURCE_GAP, ScheduledCollection};

use culprit_protocol::{RestReason, read_metrics::ReadCost};

const MIN_HEALTHY_GAP: Duration = Duration::from_secs(2);
const EXPECTED_STEP: Duration = Duration::from_secs(2);
const MAX_BATCH_MS: u32 = 30_000;
const MAX_POLL_STATEMENT_MS: u32 = 1_000;
const MAX_POLL_TOTAL_MS: u32 = 15_000;
/// A read that sends more statements is too much for each minute, so it waits with the background reads and loses its
/// precedence over them. The largest poll is MySQL's deadlock read with 25.
const MAX_POLL_QUERIES: u32 = 25;
const STATEMENT_CHARGE: Duration = Duration::from_millis(100);
const BYTES_PER_SECOND_OF_REST: u64 = 8 * 1024 * 1024;
// Healthy background pacing, capped at the existing resource gap. Polls keep
// their reserved deadline even when a background read exhausts this allowance.
const CPU_MS_PER_SECOND_OF_REST: u64 = 20;
const LOGICAL_READS_PER_SECOND_OF_REST: u64 = 5_000;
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

pub(super) struct Spacing {
    pub batch: Duration,
    /// What the length of `batch` comes from.
    pub reason: RestReason,
    pub focus: Duration,
    pub heavy: Duration,
    /// What was left of the rest before it when it started. It's added to each of these.
    pub postponed: Duration,
}

impl Spacing {
    pub fn periodic<N>(schedule: &FleetSchedule<N>, elapsed: Duration, cost: ReadCost) -> Self {
        let (batch, reason) = measured_rest(&schedule.budget, elapsed, cost);
        let heavy = batch.max(ScheduleClass::for_schedule(schedule).after_focus());
        Self { batch, reason, focus: batch, heavy, postponed: Duration::ZERO }
    }

    pub fn focused(budget: &CollectionBudget, elapsed: Duration, cost: ReadCost, postponed: Duration) -> Self {
        let (batch, reason) = measured_rest(budget, elapsed, cost);
        Self { batch, reason, focus: RESOURCE_GAP, heavy: RESOURCE_GAP, postponed }
    }
}

/// The longest rest that a read asks for, and what asks for it.
fn measured_rest(budget: &CollectionBudget, elapsed: Duration, cost: ReadCost) -> (Duration, RestReason) {
    let delay =
        |amount: Option<u64>, rate| amount.map_or(Duration::ZERO, |amount| Duration::from_secs(amount.div_ceil(rate)));
    let asked = [
        (elapsed, RestReason::Duration),
        (STATEMENT_CHARGE.saturating_mul(cost.statements), RestReason::Statements),
        (delay(cost.bytes, BYTES_PER_SECOND_OF_REST), RestReason::Bytes),
        (delay(cost.cpu_ms, CPU_MS_PER_SECOND_OF_REST), RestReason::Cpu),
        (delay(cost.logical_reads, LOGICAL_READS_PER_SECOND_OF_REST), RestReason::LogicalReads),
    ];
    let least = (ScheduleClass::minimum_rest(budget), RestReason::Pause);
    let (rest, reason) = asked.into_iter().fold(least, |most, next| if next.0 > most.0 { next } else { most });
    (rest.min(RESOURCE_GAP), reason)
}
