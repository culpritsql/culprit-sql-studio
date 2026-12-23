//! What a report says about each statement: its cost and the signals the checks read. Positions match the workload's
//! queries, so neither statement text nor database identifiers are repeated in this projection.

use crate::Severity;
use crate::resources::SignalStatus;
use crate::workload::{StatementCost, Workload};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WorkloadAssessment {
    /// Absent when the measurement does not support a daily rate.
    pub per_day: Option<DailyWorkload>,
    pub statements: Vec<StatementAssessment>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct DailyWorkload {
    pub time_ms: f64,
    pub runs: f64,
}

impl DailyWorkload {
    /// The dashboard and workload summary use the same measured counters and horizon.
    pub fn measured<P, C, V, W>(workload: &Workload<P, C, V, W>) -> Option<Self> {
        let valid = |amount: &f64| amount.is_finite() && *amount >= 0.0;
        Some(Self {
            time_ms: workload.per_day_measured(workload.total_time_ms).filter(valid)?,
            runs: workload.per_day_measured(workload.total_executions).filter(valid)?,
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StatementAssessment {
    pub cost: StatementCost,
    /// How heavy its share of database time is.
    pub share_band: Severity,
    /// A rate a day would misstate its runs: they came in a burst, there were fewer than the window has days, or only
    /// the latest interval saw them. A list says `cost.runs` instead of a rate.
    pub runs_in_words: bool,
    pub signals: Vec<StatementSignal>,
    /// Index of the warning that leads the cost panel. None means a neutral introduction.
    pub lead: Option<usize>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StatementSignal {
    pub status: SignalStatus,
    pub detail: StatementMetric,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum StatementMetric {
    Unfinished { share: f64, timeout: bool, all: bool },
    Planning { share: f64, average_ms: Option<f64>, runs_per_plan: Option<f64>, each: bool },
    PlanningDisabled,
    Jit { share: f64, per_run_ms: f64, dominates: bool },
    Lock { share: f64, per_run_ms: f64 },
    Log { bytes_per_run: f64, bytes_per_row: Option<f64>, row_takeaway: bool },
    Result { rows_per_run: f64, bytes_per_run: Option<f64> },
}
