//! A native statement counter point retains its exact identity and reset qualification without copying raw rows.
use culprit_model::{MeasurementScope, coverage::SourceState, identity::NativeQueryIdentity, time::ResetMarker};
use culprit_yugabyte_portable::reports::StatementRetryCounts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub type StatementOutcomeCounts =
    culprit_model::reports::statement_outcomes::StatementOutcomeCounts<StatementRetryCounts>;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct StatementWorkReport {
    pub source: String,
    pub context: Option<Box<culprit_protocol::NativeReadContext>>,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<StatementWorkEntry>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct StatementWorkEntry {
    pub source: String,
    pub observation_key: String,
    pub identity: NativeQueryIdentity,
    /// The population declared by this native point, independent from the member that read it.
    pub scope: MeasurementScope,
    pub observed_at: String,
    pub reset: ResetMarker,
    pub work: Vec<TemporaryWorkExplanation>,
    pub outcomes: StatementOutcomeCounts,
    pub outcome_metrics: Vec<culprit_model::Metric>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct TemporaryWorkExplanation {
    pub title: String,
    pub summary: String,
    pub metrics: Vec<culprit_model::Metric>,
    pub limitations: Vec<String>,
    pub investigation: String,
    pub verify: String,
}
