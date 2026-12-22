//! Healthy estimates size the schedule. Only a settled periodic step earns measured spacing.
//! Unfinished work always reserves the full start, timeout, shutdown and failure delay.
use super::{
    CollectionBudget, CollectionManifest, Duration, FleetSchedule, Outcome, RESOURCE_GAP, ScheduledCollection,
};

const MIN_HEALTHY_GAP: Duration = Duration::from_secs(2);
const EXPECTED_STEP: Duration = Duration::from_secs(2);
const MAX_BATCH_MS: u32 = 30_000;
const MAX_POLL_STATEMENT_MS: u32 = 1_000;
const MAX_POLL_TOTAL_MS: u32 = 15_000;
const MAX_POLL_QUERIES: u32 = 16;
const STATEMENT_CHARGE: Duration = Duration::from_millis(100);
const BYTES_PER_SECOND_OF_REST: u64 = 8 * 1024 * 1024;
// Healthy background pacing, capped at the existing resource gap. Polls keep
// their reserved deadline even when a background read exhausts this allowance.
const CPU_MS_PER_SECOND_OF_REST: u64 = 20;
const LOGICAL_READS_PER_SECOND_OF_REST: u64 = 5_000;
pub(super) const CONTINUATION_DELAY: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScheduleClass {
    Incident,
    Background,
}

impl ScheduleClass {
    pub(crate) fn for_schedule(schedule: &FleetSchedule) -> Self {
        Self::for_read(&schedule.collection, &schedule.budget)
    }

    pub(crate) fn for_read(collection: &ScheduledCollection, budget: &CollectionBudget) -> Self {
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

    pub(crate) fn short_batch(schedule: &FleetSchedule) -> bool {
        schedule.budget.total_timeout_ms <= MAX_BATCH_MS
    }

    pub(crate) fn healthy_step(schedule: &FleetSchedule) -> Duration {
        EXPECTED_STEP.min(Duration::from_millis(u64::from(schedule.budget.total_timeout_ms)))
    }

    pub(crate) fn healthy_gap(schedule: &FleetSchedule) -> Duration {
        if Self::short_batch(schedule) { MIN_HEALTHY_GAP } else { RESOURCE_GAP }
    }

    /// An admitted focused read must leave the entire resource gap before another background read.
    pub(super) fn after_focus(self) -> Duration {
        match self {
            Self::Incident => MIN_HEALTHY_GAP,
            Self::Background => RESOURCE_GAP,
        }
    }

    pub(crate) fn poll_gap() -> Duration {
        MIN_HEALTHY_GAP
    }
}

impl Outcome {
    /// The original manifest owns the statement count and charged bytes. Either can extend the
    /// measured rest, but a missing client measurement can never reduce the elapsed-time charge.
    pub(in crate::collector::fleet) fn with_measurements(self, manifest: &CollectionManifest) -> Self {
        let mut cost =
            culprit_protocol::read_metrics::ReadCost { statements: manifest.source_queries, ..Default::default() };
        if let Some(metrics) = manifest.read_metrics.as_ref() {
            cost.bytes = metrics.charged_bytes();
            if let Some(native) = metrics.native_session_work.as_deref()
                && let Some(source) = manifest.description.as_ref()
            {
                native.record_cost(source, &mut cost);
            }
        }
        self.with_cost(cost)
    }

    pub(in crate::collector::fleet) fn with_cost(self, cost: culprit_protocol::read_metrics::ReadCost) -> Self {
        if !matches!(self, Self::Complete | Self::More | Self::ContinueBatch) {
            return self;
        }
        let delay = |amount: Option<u64>, rate| {
            amount.map_or(Duration::ZERO, |amount| Duration::from_secs(amount.div_ceil(rate)))
        };
        let charge = STATEMENT_CHARGE
            .saturating_mul(cost.statements)
            .max(delay(cost.bytes, BYTES_PER_SECOND_OF_REST))
            .max(delay(cost.cpu_ms, CPU_MS_PER_SECOND_OF_REST))
            .max(delay(cost.logical_reads, LOGICAL_READS_PER_SECOND_OF_REST));
        Self::Settled { charge, continue_batch: matches!(self, Self::ContinueBatch) }
    }

    pub(super) fn continues_batch(&self) -> bool {
        matches!(self, Self::ContinueBatch | Self::Settled { continue_batch: true, .. })
    }

    pub(super) fn batch_gap(&self, schedule: &FleetSchedule, elapsed: Duration) -> Duration {
        let work = match self {
            Self::Settled { charge, .. } => elapsed.max(*charge),
            _ => elapsed,
        };
        work.clamp(ScheduleClass::healthy_gap(schedule), RESOURCE_GAP)
    }
}
