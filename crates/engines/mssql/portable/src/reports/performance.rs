//! SQL Server performance records shared by interpretation and presentation.
use culprit_model::MeasurementScope;
use culprit_model::Metric;
use culprit_model::SourceState;
use culprit_model::native_counters::CounterRatioIssue;
use culprit_model::native_counters::CounterRatioKind;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum MssqlResourceGovernorCounterKind {
    WorkloadGroup,
    ResourcePool,
}

/// Native populations remain distinct even when an original identity has been withheld.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PerformanceCounterPopulation {
    SharedServer,
    /// The native bodies keep Server scope; an authenticated pool anchor owns this current population.
    SharedPool,
    SelectedDatabase,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct CounterRatioEntry {
    pub observation_key: String,
    pub kind: CounterRatioKind,
    pub scope: MeasurementScope,
    pub observed_at: Option<String>,
    /// Absent when neither expected native input was observed; the source expectation is not a native object.
    pub native_object: Option<String>,
    pub native_instance: Option<String>,
    pub issues: Vec<CounterRatioIssue>,
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct CounterRatioReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub read_complete: bool,
    pub declared_ratios: u32,
    pub presented_ratios: u32,
    pub entries_limited: bool,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<CounterRatioEntry>,
}

impl MssqlResourceGovernorCounterKind {
    pub fn key(self) -> &'static str {
        match self {
            Self::WorkloadGroup => "workload-group",
            Self::ResourcePool => "resource-pool",
        }
    }
}
