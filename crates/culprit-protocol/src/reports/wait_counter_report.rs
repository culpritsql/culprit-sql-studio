//! Exact source wait counters remain independent from categories, sampled deltas and statement time.
use crate::{ObservationReadContext, wait_semantics::WaitCounterObservation};
use culprit_model::{Counter, Metric, SourceOutcome};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum WaitCounterIssue {
    SignalExceedsTotal,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct WaitCounterEntry {
    pub observation: WaitCounterObservation,
    /// Checked total minus signal; unavailable when original native values contradict that subtraction.
    pub resource_wait_time_ms: Option<Counter>,
    pub issues: Vec<WaitCounterIssue>,
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct WaitCounterReport {
    pub context: Option<ObservationReadContext>,
    pub sources: Vec<SourceOutcome>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<WaitCounterEntry>,
}
