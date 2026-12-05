//! Independent measurements for one execution period.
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

#[cfg(test)]
mod tests {
    use super::*;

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
