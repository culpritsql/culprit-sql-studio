//! Numeric gates and coverage rules shared by portable findings.

use culprit_model::{
    Severity, SourceState,
    coverage::source_outcome,
    workload::{PER_DAY_MIN_HOURS, QueryStat, RATE_MIN_HOURS},
};

use crate::Scan;

pub const HOURS_PER_DAY: f64 = 24.0;
const SECONDS_PER_HOUR: f64 = 3600.0;
pub const MIN_ABSENCE_HOURS: f64 = 7.0 * HOURS_PER_DAY;

mod history;
pub mod requirements;

pub use culprit_model::plan::INDEX_KEEPS_AT_MOST;
pub use history::{
    LockAdvice, all_stopped, last_ran_by_first_scan, lock_advice, query_is_history, query_stopped, ran_once,
    shared_silence,
};

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum RateBasis {
    #[default]
    Unknown,
    ObservedTotal,
    WindowHours(f64),
    CounterHours(f64),
    ScanHours(f64),
}

impl RateBasis {
    pub fn per_day_is_measured(self) -> bool {
        match self {
            Self::WindowHours(hours) | Self::CounterHours(hours) | Self::ScanHours(hours) => {
                hours.is_finite() && hours >= PER_DAY_MIN_HOURS
            }
            Self::Unknown | Self::ObservedTotal => false,
        }
    }
}

/// Workload window semantics remain with the model's admitted workload.
pub fn rate_per_day(scan: &Scan<'_>, total: Option<f64>) -> Option<f64> {
    scan.base().fields().workload.as_ref()?.rate_per_day(measured_total(total)?)
}

pub fn rate_per_day_of(scan: &Scan<'_>, queries: &[&QueryStat], total: Option<f64>) -> Option<f64> {
    let total = measured_total(total)?;
    let workload = scan.base().fields().workload.as_ref()?;
    if queries.is_empty() {
        return workload.rate_per_day(total);
    }
    let (time, runs) =
        queries.iter().fold((0., 0.), |(time, runs), query| (time + query.total_time_ms, runs + query.executions));
    queries
        .iter()
        .map(|query| {
            let part = match (time > 0.0, runs > 0.0) {
                (true, _) => query.total_time_ms / time,
                (false, true) => query.executions / runs,
                _ => 1.0 / queries.len() as f64,
            };
            workload.rate_per_day_of(query, total * part)
        })
        .sum()
}

/// For counters whose reset, scope and observed clock have already been established.
pub fn counter_rate_per_day(total: Option<f64>, counted_hours: Option<f64>) -> Option<f64> {
    let hours = counted_hours.filter(|hours| hours.is_finite() && *hours >= RATE_MIN_HOURS)?;
    let rate = measured_total(total)? / (hours / HOURS_PER_DAY);
    rate.is_finite().then_some(rate)
}

/// A counter's own recorded reset clock. The caller establishes the source and population.
pub fn counter_rate_per_day_since(
    total: Option<f64>,
    reset: &culprit_model::ResetMarker,
    observed_at: &culprit_model::UtcInstant,
) -> Option<f64> {
    let hours = (culprit_model::format::epoch_seconds(observed_at.as_str())?
        - culprit_model::format::epoch_seconds(reset.at()?)?)
        / SECONDS_PER_HOUR;
    counter_rate_per_day(total, Some(hours))
}

fn measured_total(total: Option<f64>) -> Option<f64> {
    total.filter(|total| total.is_finite() && *total >= 0.0)
}

/// Require a complete admitted population and a week of observed counters.
pub fn absence_is_supported(complete: bool, counted_hours: Option<f64>) -> bool {
    complete && counted_hours.is_some_and(|hours| hours.is_finite() && hours >= MIN_ABSENCE_HOURS)
}

pub fn silent_long_enough(seconds: f64) -> bool {
    seconds.is_finite() && seconds >= PER_DAY_MIN_HOURS * SECONDS_PER_HOUR
}

pub fn selective_enough_for_index(kept_share: Option<f64>) -> bool {
    kept_share.is_some_and(|share| (0.0..=INDEX_KEEPS_AT_MOST).contains(&share))
}

pub use culprit_model::finding::FixActionKind;

pub fn severity_for_share(share: f64) -> Severity {
    if share >= 0.15 {
        return Severity::High;
    }
    if share >= 0.03 {
        return Severity::Medium;
    }
    Severity::Low
}

/// Database time a day a finding needs behind it for Medium, and for High: a share of a quiet database's time is still a
/// small number.
pub const MEDIUM_MS_A_DAY: f64 = 60_000.0;
pub const HIGH_MS_A_DAY: f64 = 600_000.0;

pub fn severity_for_amount(a_day_ms: f64) -> Severity {
    if a_day_ms >= HIGH_MS_A_DAY {
        Severity::High
    } else if a_day_ms >= MEDIUM_MS_A_DAY {
        Severity::Medium
    } else {
        Severity::Low
    }
}

/// `a_day` is `time_ms` a day where a period was measured. Under an hour of data it is unknown, and the time counts as
/// it came. Over a period nobody knows, any amount could be small.
pub fn severity_for_workload_time<P, C, V, W>(
    workload: Option<&culprit_model::workload::Workload<P, C, V, W>>,
    a_day: Option<f64>,
    time_ms: f64,
    share: f64,
) -> Severity {
    let by_amount = match (workload, a_day) {
        (None, _) => Severity::Low,
        (Some(_), Some(a_day)) => severity_for_amount(a_day),
        (Some(w), None) if w.window_unknown() => Severity::Low,
        (Some(_), None) => severity_for_amount(time_ms),
    };
    let share = match workload.and_then(|w| Some((w, w.untracked_time_ms?))) {
        Some((w, untracked)) if w.total_time_ms + untracked > 0.0 => share.min(time_ms / (w.total_time_ms + untracked)),
        _ => share,
    };
    severity_for_share(share).min(by_amount)
}

/// Severity for time spent over the last `hours` of the window (since a plan took over, since a change):
/// the amount a day over those hours, or under an hour their own total, so a regression that began this morning isn't
/// diluted by the week before it.
pub fn severity_for_recent_time(hours: f64, time_ms: f64, share: f64) -> Severity {
    let a_day = if hours >= RATE_MIN_HOURS { time_ms * HOURS_PER_DAY / hours } else { time_ms };
    severity_for_share(share).min(severity_for_amount(a_day))
}

/// Only recorded gaps qualify the workload. A missing outcome does not prove that the read failed.
enum WorkloadGap<'a> {
    Source { name: &'static str, outcome: &'a culprit_model::SourceOutcome },
    ObservedPopulation,
}

fn workload_gap<'a, P, C, V, W>(
    workload: &culprit_model::workload::Workload<P, C, V, W>,
    sources: &'a [culprit_model::SourceOutcome],
) -> Option<WorkloadGap<'a>> {
    let name = workload.evidence_source();
    if let Some(outcome) = source_outcome(sources, name)
        && matches!(outcome.state, SourceState::Partial | SourceState::Unavailable)
    {
        return Some(WorkloadGap::Source { name, outcome });
    }
    workload
        .population_catalog
        .as_ref()
        .filter(|catalog| catalog.is_valid() && !catalog.has_complete_membership())
        .map(|_| WorkloadGap::ObservedPopulation)
}

pub fn complete_workload<P, C, V, W>(
    workload: &culprit_model::workload::Workload<P, C, V, W>,
    sources: &[culprit_model::SourceOutcome],
) -> bool {
    workload_gap(workload, sources).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::workload::Workload;
    use serde_json::json;

    #[test]
    fn an_unknown_period_never_grades_an_amount_above_low() {
        const AN_HOUR_MS: f64 = 3_600_000.0;
        let graded = |window_hours: Option<f64>| {
            let workload: Workload = serde_json::from_value(json!({
                "source": "fixture", "kind": "query-store", "windowed": true, "window_hours": window_hours,
                "query_count": 1.0, "total_time_ms": AN_HOUR_MS, "total_executions": 1.0, "queries": [],
            }))
            .unwrap();
            severity_for_workload_time(Some(&workload), workload.rate_per_day(AN_HOUR_MS), AN_HOUR_MS, 1.0)
        };
        assert_eq!(graded(Some(24.0)), Severity::High);
        assert_eq!(graded(Some(24.0 * 30.0)), Severity::Medium);
        assert_eq!(graded(Some(0.5)), Severity::High, "under an hour, the time counts as it came");
        assert_eq!(graded(None), Severity::Low);
    }
}
