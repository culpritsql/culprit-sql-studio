//! Fit automatic schedules into the workspace and each admission group.
use super::scheduler::{FleetSchedule, ScheduleClass, ScheduledCollection, native_reservation};
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_protocol::{
    CollectionBudget, DatasetFields, MAX_HISTORY_WINDOW_SECONDS, NativeDatasetRules,
    collector_fleet::MIN_ACTIVITY_POLL_SECONDS,
};
use std::time::Duration;

pub const STANDARD_PERIOD_SECONDS: u32 = 300;
pub const QUERY_STEP_SECONDS: u32 = 120;
pub const CATALOG_PERIOD_SECONDS: u32 = 6 * 3_600;
pub const STATISTICS_PERIOD_SECONDS: u32 = 3_600;
const MAX_STANDARD_PERIOD_SECONDS: u32 = 86_400;
pub const CAPACITY_UNITS: u64 = 1_000_000;

/// The read of an engine's own dataset says itself how often it repeats. What several engines read has one time for all.
pub fn preferred_period<N: NativeDatasetRules>(collection: &ScheduledCollection<N>, budget: &CollectionBudget) -> u32 {
    if ScheduleClass::for_read(collection, budget) == ScheduleClass::Incident {
        return MIN_ACTIVITY_POLL_SECONDS;
    }
    match collection {
        // Discovery and the first closed interval each need a turn.
        ScheduledCollection::QueryHistory { .. } => QUERY_STEP_SECONDS,
        ScheduledCollection::Snapshot { dataset: DatasetFields::Native(dataset) } => {
            dataset.repeats_every().unwrap_or(STANDARD_PERIOD_SECONDS)
        }
        ScheduledCollection::Snapshot { dataset: DatasetFields::Statistics } => STATISTICS_PERIOD_SECONDS,
        ScheduledCollection::Snapshot { dataset }
            if dataset.supports_standalone_catalog() || matches!(dataset, DatasetFields::Objects) =>
        {
            CATALOG_PERIOD_SECONDS
        }
        _ => STANDARD_PERIOD_SECONDS,
    }
}

#[derive(Clone, Copy)]
pub struct Periods {
    incident: u32,
    history: Option<u32>,
    background: Option<u32>,
}

impl Periods {
    pub fn minimum<N>(self, schedule: &FleetSchedule<N>) -> Option<u32> {
        match schedule.collection {
            ScheduledCollection::QueryHistory { .. } => self.history,
            _ if ScheduleClass::for_schedule(schedule) == ScheduleClass::Incident => Some(self.incident),
            _ => self.background,
        }
    }
}

/// Only work against the same physical resource must pay its cooldown. Other
/// groups can use the workspace while that resource is resting.
#[derive(Clone, Copy)]
pub enum SchedulingScope {
    Workspace,
    Resource,
}

impl SchedulingScope {
    pub fn reservation<N>(self, schedule: &FleetSchedule<N>, minimum_period: u32) -> u64 {
        let period = schedule.every_seconds.max(minimum_period);
        let rest = match self {
            Self::Workspace => Duration::ZERO,
            Self::Resource => ScheduleClass::minimum_rest(&schedule.budget),
        };
        units(ScheduleClass::healthy_step(schedule) + rest, period)
    }

    fn guard<N>(self, schedule: &FleetSchedule<N>) -> Duration {
        let rest = match self {
            Self::Workspace => Duration::ZERO,
            Self::Resource => ScheduleClass::poll_gap(),
        };
        native_reservation(&schedule.budget) + rest
    }

    pub fn periods<N>(
        self,
        explicit: &[&FleetSchedule<N>],
        candidates: &[&FleetSchedule<N>],
    ) -> Result<Option<Periods>> {
        let mut used = 0u64;
        for schedule in explicit {
            used = used
                .checked_add(self.reservation(schedule, 0))
                .ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        }
        let Some(available) = CAPACITY_UNITS.checked_sub(used).filter(|value| *value > 0) else {
            return Ok(None);
        };
        let (polls, background): (Vec<_>, Vec<_>) = candidates
            .iter()
            .copied()
            .partition(|schedule| ScheduleClass::for_schedule(schedule) == ScheduleClass::Incident);
        // A healthy step pays only its expected work. A poll cycle also needs one opening
        // wide enough for the longest admitted step, including cancellation and restart.
        let guard = explicit
            .iter()
            .chain(&background)
            .filter(|schedule| ScheduleClass::for_schedule(schedule) == ScheduleClass::Background)
            .map(|schedule| self.guard(schedule))
            .max()
            .unwrap_or_default();
        let explicit_poll = explicit
            .iter()
            .filter(|schedule| ScheduleClass::for_schedule(schedule) == ScheduleClass::Incident)
            .map(|schedule| schedule.every_seconds)
            .min();
        let poll_cost = |period| {
            let shortest =
                explicit_poll.into_iter().chain(polls.iter().map(|poll| poll.every_seconds.max(period))).min();
            shortest.map_or(0, |period| units(guard, period)) + self.cost(&polls, period)
        };
        // Reserve at least a quarter of the remaining healthy capacity for background work.
        let allowance = if background.is_empty() { available } else { available * 3 / 4 };
        let Some(incident) = fit(MIN_ACTIVITY_POLL_SECONDS, allowance, poll_cost) else {
            return Ok(None);
        };
        let available = available - poll_cost(incident);
        let (history, other): (Vec<_>, Vec<_>) = background
            .into_iter()
            .partition(|schedule| matches!(schedule.collection, ScheduledCollection::QueryHistory { .. }));
        let allowance = if other.is_empty() { available } else { available / 2 };
        let history_period = fit(QUERY_STEP_SECONDS, allowance, |period| self.cost(&history, period));
        let available = available - history_period.map_or(0, |period| self.cost(&history, period));
        let background = fit(STANDARD_PERIOD_SECONDS, available, |period| self.cost(&other, period));
        Ok(Some(Periods { incident, history: history_period, background }))
    }

    fn cost<N>(self, schedules: &[&FleetSchedule<N>], minimum: u32) -> u64 {
        schedules.iter().map(|schedule| self.reservation(schedule, minimum)).sum()
    }
}

fn units(cost: Duration, period: u32) -> u64 {
    let micros = cost.as_micros() as u64;
    micros.div_ceil(u64::from(period))
}

fn fit(minimum: u32, available: u64, cost: impl Fn(u32) -> u64) -> Option<u32> {
    // The healthy duty cycle falls monotonically as the minimum period increases.
    let fits = |period| cost(period) <= available;
    let (mut fastest, mut slowest) = (minimum, MAX_STANDARD_PERIOD_SECONDS);
    if !fits(slowest) {
        return None;
    }
    while fastest < slowest {
        let period = fastest + (slowest - fastest) / 2;
        if fits(period) {
            slowest = period;
        } else {
            fastest = period + 1;
        }
    }
    Some(fastest)
}

/// The timer starts after completion. A window of precisely one period would
/// fall behind by every capture's duration, even without contention or retries.
pub fn apply_period<N>(schedule: &mut FleetSchedule<N>, minimum: u32) -> u32 {
    let period = minimum.max(schedule.every_seconds);
    schedule.every_seconds = period;
    let catch_up = period.saturating_mul(2).min(MAX_HISTORY_WINDOW_SECONDS);
    match &mut schedule.collection {
        ScheduledCollection::QueryHistory { lookback_seconds, reconcile_seconds } => {
            *reconcile_seconds = (*reconcile_seconds).max(catch_up);
            *lookback_seconds = *reconcile_seconds;
        }
        ScheduledCollection::ResourceHistory { window_seconds, .. }
        | ScheduledCollection::DeadlockHistory { window_seconds, .. } => {
            *window_seconds = (*window_seconds).max(catch_up);
        }
        _ => {}
    }
    period
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resource_history() -> FleetSchedule<()> {
        FleetSchedule {
            id: "history".into(),
            collection: ScheduledCollection::ResourceHistory { window_seconds: 600, overlap_seconds: 0 },
            every_seconds: STANDARD_PERIOD_SECONDS,
            jitter_seconds: 0,
            budget: CollectionBudget { total_timeout_ms: 15_000, statement_timeout_ms: 1_000, ..Default::default() },
        }
    }

    #[test]
    fn shared_pool_cooldown_does_not_consume_the_other_pools_workspace_time() {
        let jobs = (0..100).map(|_| resource_history()).collect::<Vec<_>>();
        let jobs = jobs.iter().collect::<Vec<_>>();
        let workspace = SchedulingScope::Workspace.periods(&[], &jobs).unwrap().unwrap().background.unwrap();
        let shared = SchedulingScope::Resource.periods(&[], &jobs).unwrap().unwrap().background.unwrap();
        assert_eq!(workspace, STANDARD_PERIOD_SECONDS);
        assert!(shared > workspace);
        for (period, fits) in [(shared, true), (shared - 1, false)] {
            let used = jobs.iter().map(|job| SchedulingScope::Resource.reservation(job, period)).sum::<u64>();
            assert_eq!(used <= CAPACITY_UNITS, fits);
        }
    }

    #[test]
    fn adding_databases_degrades_periods_instead_of_dropping_all_automatic_jobs() {
        let mut previous = (0, 0, 0);
        for databases in [1, 2, 5, 6, 10, 25, 50] {
            let mut candidates = Vec::new();
            let mut explicit = Vec::new();
            for _ in 0..databases {
                for period in [900, 3_600] {
                    let mut job = resource_history();
                    job.every_seconds = period;
                    job.collection = ScheduledCollection::Snapshot { dataset: DatasetFields::Operational };
                    explicit.push(job);
                }
                for _ in 0..2 {
                    let mut incident = resource_history();
                    incident.collection = ScheduledCollection::Activity { policy: Default::default() };
                    incident.budget.max_queries = 12;
                    incident.every_seconds = MIN_ACTIVITY_POLL_SECONDS;
                    candidates.push(incident);
                }
                let mut history = resource_history();
                history.collection =
                    ScheduledCollection::QueryHistory { lookback_seconds: 7_200, reconcile_seconds: 7_200 };
                history.every_seconds = QUERY_STEP_SECONDS;
                candidates.push(history);
                candidates.extend((0..18).map(|_| resource_history()));
            }
            let scope = SchedulingScope::Resource;
            let explicit = explicit.iter().collect::<Vec<_>>();
            let candidates = candidates.iter().collect::<Vec<_>>();
            let periods = scope.periods(&explicit, &candidates).unwrap().unwrap();
            let current = (periods.incident, periods.history.unwrap(), periods.background.unwrap());
            assert!(current.0 >= previous.0 && current.1 >= previous.1 && current.2 >= previous.2);
            if databases <= 2 {
                assert_eq!((current.0, current.1), (MIN_ACTIVITY_POLL_SECONDS, QUERY_STEP_SECONDS));
            }
            let automatic: u64 =
                candidates.iter().map(|job| scope.reservation(job, periods.minimum(job).unwrap())).sum();
            let guard = units(scope.guard(explicit[0]), current.0);
            assert!(scope.cost(&explicit, 0) + guard + automatic <= CAPACITY_UNITS);
            previous = current;
        }
    }

    #[test]
    fn a_late_history_capture_can_catch_up_without_violating_the_window_limit() {
        for period in [900, 2_500, MAX_HISTORY_WINDOW_SECONDS] {
            let mut schedule = resource_history();
            apply_period(&mut schedule, period);
            schedule.validate().unwrap();
            let ScheduledCollection::ResourceHistory { window_seconds, .. } = schedule.collection else { panic!() };
            assert_eq!(window_seconds, (period * 2).min(MAX_HISTORY_WINDOW_SECONDS));
        }
    }
}
