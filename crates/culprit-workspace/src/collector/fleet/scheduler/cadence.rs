//! Healthy estimates size the schedule. Only a settled step earns measured spacing.
//! Unfinished work always reserves the full start, timeout, shutdown and failure delay.
use super::{CollectionBudget, CollectionManifest, Duration, FleetSchedule, RESOURCE_GAP, ScheduledCollection};

use culprit_protocol::read_metrics::ReadCost;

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
        Self::bounded(&schedule.budget)
    }

    pub(super) fn bounded(budget: &CollectionBudget) -> bool {
        budget.total_timeout_ms <= MAX_BATCH_MS
    }

    pub(crate) fn healthy_step(schedule: &FleetSchedule) -> Duration {
        EXPECTED_STEP.min(Duration::from_millis(u64::from(schedule.budget.total_timeout_ms)))
    }

    pub(crate) fn healthy_gap(schedule: &FleetSchedule) -> Duration {
        if Self::short_batch(schedule) { MIN_HEALTHY_GAP } else { RESOURCE_GAP }
    }

    /// A long batch always needs a full gap after an investigation.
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

/// The same receipt pays for native work regardless of how its caller classifies the outcome.
pub(in crate::collector::fleet) fn recorded_cost(manifest: &CollectionManifest) -> ReadCost {
    let mut cost = ReadCost { statements: manifest.source_queries, ..Default::default() };
    if let Some(metrics) = manifest.read_metrics.as_ref() {
        cost.bytes = metrics.charged_bytes();
        if let Some(native) = metrics.native_session_work.as_deref()
            && let Some(source) = manifest.description.as_ref()
        {
            native.record_cost(source, &mut cost);
        }
    }
    cost
}

pub(super) struct Spacing {
    pub batch: Duration,
    pub focus: Duration,
    pub heavy: Duration,
}

impl Spacing {
    pub fn periodic(schedule: &FleetSchedule, elapsed: Duration, cost: ReadCost) -> Self {
        let batch = measured_rest(&schedule.budget, elapsed, cost);
        let heavy = batch.max(ScheduleClass::for_schedule(schedule).after_focus());
        Self { batch, focus: batch, heavy }
    }

    pub fn focused(budget: &CollectionBudget, elapsed: Duration, cost: ReadCost) -> Self {
        Self { batch: measured_rest(budget, elapsed, cost), focus: RESOURCE_GAP, heavy: RESOURCE_GAP }
    }
}

fn measured_rest(budget: &CollectionBudget, elapsed: Duration, cost: ReadCost) -> Duration {
    if !ScheduleClass::bounded(budget) {
        return RESOURCE_GAP;
    }
    let delay =
        |amount: Option<u64>, rate| amount.map_or(Duration::ZERO, |amount| Duration::from_secs(amount.div_ceil(rate)));
    elapsed
        .max(STATEMENT_CHARGE.saturating_mul(cost.statements))
        .max(delay(cost.bytes, BYTES_PER_SECOND_OF_REST))
        .max(delay(cost.cpu_ms, CPU_MS_PER_SECOND_OF_REST))
        .max(delay(cost.logical_reads, LOGICAL_READS_PER_SECOND_OF_REST))
        .clamp(MIN_HEALTHY_GAP, RESOURCE_GAP)
}
