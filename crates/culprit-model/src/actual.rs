//! Portable operator progress and actual-plan measurements.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::plan::actual::{
    ActualSummary, NodeRuntime, TriggerTiming, WorkerSkew, actual_summary_for, own_times, self_times,
    trigger_timings_for, worker_skew,
};
#[cfg(not(culprit_browser_catalog))]
pub use crate::plan::actual::{actual_summary_in, trigger_timings_in};

/// Whether an operator of a running statement has started, is producing rows, or has finished.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum NodeState {
    Pending,
    Running,
    Done,
}

/// One operator of a running statement, so far.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NodeProgress {
    pub node_id: u32,
    pub state: NodeState,
    /// Rows produced so far, across executions and threads.
    pub rows: Option<f64>,
    /// Rows the optimizer expected in total; `rows / est_rows` is how far along the operator is, when the estimate holds.
    pub est_rows: Option<f64>,
    pub elapsed_ms: Option<f64>,
    pub cpu_ms: Option<f64>,
    pub logical_reads: Option<f64>,
    /// How far along the operator is, 0..1. `None` when nothing measured says.
    pub fraction: Option<f64>,
    /// How many times its estimate the operator has produced, once it's clearly past it.
    pub over_estimate: Option<f64>,
}

/// Minimum live operator row-to-estimate ratio (`1.5x`) before flagging an operator as running over its estimate.
pub const LIVE_ROW_MISESTIMATE_FACTOR: f64 = 1.5;

impl NodeProgress {
    /// Fill in what follows from the counters, so every surface shows the same progress.
    pub fn assess(&mut self) {
        self.fraction = self.measured_fraction();
        self.over_estimate = self.over_estimate_factor();
    }

    /// Ratio `rows / est_rows` when `est_rows >= 1.0` and `rows > est_rows * LIVE_ROW_MISESTIMATE_FACTOR`.
    fn over_estimate_factor(&self) -> Option<f64> {
        let (rows, estimate) = self.rows.zip(self.est_rows)?;
        (rows.is_finite() && estimate.is_finite() && estimate >= 1.0 && rows > estimate * LIVE_ROW_MISESTIMATE_FACTOR)
            .then(|| rows / estimate)
    }

    /// Progress when the counters or the observed terminal state establish it.
    fn measured_fraction(&self) -> Option<f64> {
        match self.state {
            NodeState::Done => Some(1.0),
            NodeState::Pending => self.rows.filter(|rows| *rows == 0.0),
            NodeState::Running => {
                let rows = self.rows.filter(|rows| rows.is_finite() && *rows >= 0.0)?;
                let expected = self.est_rows.filter(|estimate| estimate.is_finite() && *estimate >= 1.0)?;
                Some((rows / expected).min(0.99))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_and_measured_zero_rows_have_different_progress() {
        let mut node = NodeProgress {
            node_id: 1,
            state: NodeState::Running,
            rows: None,
            est_rows: Some(12.0),
            elapsed_ms: Some(2.0),
            cpu_ms: None,
            logical_reads: None,
            fraction: None,
            over_estimate: None,
        };
        assert_eq!(node.measured_fraction(), None);
        assert!(serde_json::to_value(&node).unwrap()["rows"].is_null());
        node.rows = Some(0.0);
        assert_eq!(node.measured_fraction(), Some(0.0));
        node.est_rows = None;
        assert_eq!(node.measured_fraction(), None);
        node.state = NodeState::Done;
        assert_eq!(node.measured_fraction(), Some(1.0));
    }

    #[test]
    fn over_estimate_factor_requires_one_expected_row_and_exceeding_live_threshold() {
        let mut node = NodeProgress {
            node_id: 1,
            state: NodeState::Running,
            rows: Some(150.0),
            est_rows: Some(100.0),
            elapsed_ms: None,
            cpu_ms: None,
            logical_reads: None,
            fraction: None,
            over_estimate: None,
        };
        assert_eq!(node.over_estimate_factor(), None, "exact 1.5x stays at threshold");
        node.rows = Some(151.0);
        assert_eq!(node.over_estimate_factor(), Some(1.51));
        node.est_rows = Some(0.5);
        assert_eq!(node.over_estimate_factor(), None);
    }
}
