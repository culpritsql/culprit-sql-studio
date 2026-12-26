//! Independent measurements for one execution period.
use crate::i18n::ReportText;
use crate::workload::TimelineSource;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::plan_leaves::Period;

/// Execution-weighted totals. An unmeasured component is null, including after merging partial intervals.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct PeriodStats {
    pub executions: Option<f64>,
    pub total_ms: Option<f64>,
    pub mean_ms: Option<f64>,
    pub min_ms: Option<f64>,
    pub max_ms: Option<f64>,
}

pub fn mean_per_execution(executions: Option<f64>, total_ms: Option<f64>) -> Option<f64> {
    let count = executions.filter(|count| count.is_finite() && *count > 0.0)?;
    let total = total_ms.filter(|total| total.is_finite() && *total >= 0.0)?;
    let mean = total / count;
    mean.is_finite().then_some(mean)
}

impl PeriodStats {
    pub fn new(executions: Option<f64>, total_ms: Option<f64>) -> Self {
        let valid = |value: &f64| value.is_finite() && *value >= 0.0;
        let executions = executions.filter(valid);
        let total_ms = total_ms.filter(valid);
        Self { executions, total_ms, mean_ms: mean_per_execution(executions, total_ms), min_ms: None, max_ms: None }
    }

    pub fn measured(executions: f64, total_ms: f64) -> Self {
        Self::new(Some(executions), Some(total_ms))
    }

    /// Require every component before attaching a measurement to a query or a plan.
    pub fn known_runtime(&self) -> Option<(f64, f64, f64)> {
        Some((self.executions?, self.total_ms?, self.mean_ms?))
    }

    /// Merge measurements of disjoint parts of the same period. Losing one component leaves the other intact.
    pub fn add(&mut self, other: &Self) {
        let sum = |left: Option<f64>, right: Option<f64>| {
            left.zip(right).map(|(left, right)| left + right).filter(|value| value.is_finite())
        };
        self.executions = sum(self.executions, other.executions);
        self.total_ms = sum(self.total_ms, other.total_ms);
        self.mean_ms = mean_per_execution(self.executions, self.total_ms);
        self.min_ms = merge_extreme(self.min_ms, other.min_ms, f64::min);
        self.max_ms = merge_extreme(self.max_ms, other.max_ms, f64::max);
    }
}

fn merge_extreme(left: Option<f64>, right: Option<f64>, op: impl FnOnce(f64, f64) -> f64) -> Option<f64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(op(left, right)),
        _ => left.or(right),
    }
}

/// One plan (or, for sources without plan history, one plan shape Culprit captured) in both periods.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct PlanPeriods {
    pub id: String,
    /// Where the plan spends its effort, e.g. "Seq Scan on orders", when known.
    pub label: Option<ReportText>,
    pub baseline: Option<PeriodStats>,
    pub recent: Option<PeriodStats>,
    /// When the plan first ran inside the recent period (UTC ISO 8601).
    pub first_recent: Option<String>,
}

/// What a source measured for one query in each period, before Culprit judges it.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct QueryPeriods {
    pub query_id: String,
    pub text: String,
    pub object_name: Option<String>,
    pub baseline: Option<PeriodStats>,
    pub recent: Option<PeriodStats>,
    pub plans: Vec<PlanPeriods>,
    /// Why a missing period can't be read as "didn't run" (sources that only track their heaviest queries). With a
    /// reason, a query seen in one period only is not comparable rather than new or stopped.
    pub untracked: Option<ReportText>,
}

/// Everything a source measured for a comparison.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct PeriodData {
    pub source: TimelineSource,
    /// The actual source-owned execution population shared by both periods. None means unpartitioned data.
    pub population: Option<crate::NativeIdentity>,
    pub baseline: Period,
    pub recent: Period,
    pub baseline_total: PeriodStats,
    pub recent_total: PeriodStats,
    /// Share of the baseline period the source has data for (0–1). Below one half, a query missing from the baseline
    /// may simply not have been recorded, so it is "not comparable" rather than "new".
    pub baseline_coverage: f64,
    /// The same share of the recent period, `None` when the source can't tell. Unless at least one half is known to be
    /// recorded, a query missing from the recent period may still run, so it is "not comparable" rather than "stopped".
    pub recent_coverage: Option<f64>,
    /// When the source's data ends (UTC ISO 8601), if it says so and that is before the end of the recent period.
    pub recorded_until: Option<String>,
    pub queries: Vec<QueryPeriods>,
    pub notes: Vec<ReportText>,
    /// Why the source can't compare these periods at all (too few scans, no data inside them), when it can't.
    #[serde(default)]
    pub unavailable: Option<ReportText>,
    /// How the periods follow Culprit's own scans, where they do.
    #[serde(default)]
    pub periods_from_scans: Option<ReportText>,
}

/// UTC seconds at the comparison clock's recorded millisecond precision.
pub fn epoch(text: &str) -> Option<f64> {
    crate::parse_utc_instant(text).ok().map(|t| t.timestamp_millis() as f64 / 1000.0)
}

/// `2026-10-11 14:05:00` (UTC) for an ISO 8601 time, to embed in SQL. `None` for anything else, so only a time Culprit
/// formatted itself reaches a statement.
pub fn sql_timestamp(iso: &str) -> Option<String> {
    crate::parse_utc_instant(iso).ok().map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_period_one_nanosecond_short_of_an_hour_cannot_support_an_hourly_rate() {
        let hours = |start: &str, end: &str| Period { start: start.into(), end: end.into() }.hours();
        assert!(hours("2020-01-01T06:00:00.000000001Z", "2020-01-01T07:00:00Z") < crate::time::RATE_MIN_HOURS);
        assert!(hours("2020-01-01T06:00:00Z", "2020-01-01T06:59:59.999999999Z") < crate::time::RATE_MIN_HOURS);
        assert_eq!(hours("2020-01-01T07:00:00.000000001+01:00", "2020-01-01T07:00:00.000000001Z"), 1.0);
        assert!(hours("2020-01-01T06:00:00Z", "2020-01-01T07:00:00.000000001Z") > crate::time::RATE_MIN_HOURS);
        assert_eq!(hours("2020-01-01T07:00:00Z", "2020-01-01T06:00:00Z"), 0.0);
        assert_eq!(hours("invalid", "2020-01-01T06:00:00Z"), 0.0);
    }

    #[test]
    fn a_mean_needs_a_known_positive_count_and_a_known_total() {
        for (executions, total, mean) in [
            (None, Some(0.0), None),
            (Some(0.0), Some(0.0), None),
            (Some(2.0), None, None),
            (Some(2.0), Some(0.0), Some(0.0)),
            (Some(2.0), Some(6.0), Some(3.0)),
        ] {
            let stats = PeriodStats::new(executions, total);
            assert_eq!(stats.mean_ms, mean);
            assert_eq!(stats.executions, executions);
            assert_eq!(stats.total_ms, total);
        }
    }

    #[test]
    fn merging_preserves_independent_measurements_and_zero() {
        let mut stats = PeriodStats::measured(2.0, 0.0);
        stats.add(&PeriodStats::new(None, Some(0.0)));
        assert_eq!(stats.executions, None);
        assert_eq!(stats.total_ms, Some(0.0));
        assert_eq!(stats.mean_ms, None);
        let json = serde_json::to_value(&stats).unwrap();
        assert!(json["executions"].is_null());
        assert_eq!(json["total_ms"], 0.0);
    }
}
