//! Query Store fragment reports retain one original read and its individual row references.
use super::page_reads::{PageServerReadExplanation, PageServerReadStatistics};
use culprit_model::{
    Metric, SourceState, TelemetryInterval,
    runtime_measurement::{NativeMeasurementKey, RuntimeMetricKey, RuntimeMetricUnit},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueryRuntimeFragmentMetric {
    pub key: RuntimeMetricKey,
    pub unit: RuntimeMetricUnit,
    pub title: String,
    pub statistics: Vec<Metric>,
}

/// Exact original runtime fragments retain native endpoints independently of any workload aggregation.
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct QueryRuntimeFragmentEntry<Ref> {
    pub reference: Ref,
    pub native: NativeMeasurementKey,
    pub executions: String,
    /// Original native execution timestamps; source semantics stay separate from acquisition clocks.
    pub first_execution_at: Option<String>,
    pub last_execution_at: Option<String>,
    pub metrics: Vec<QueryRuntimeFragmentMetric>,
    /// Existing five native page-server statistics retain their independent availability and units.
    pub page_server_reads: Option<Box<PageServerReadStatistics>>,
    pub page_server_explanation: Option<Box<PageServerReadExplanation>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct QueryRuntimeFragmentReport<Ref, Read> {
    pub source: String,
    pub source_state: SourceState,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub selected_rows: Option<u32>,
    pub observed_rows: u32,
    pub read_complete: bool,
    pub references_complete: Option<bool>,
    pub presentation_limited: bool,
    pub read: Option<Box<Read>>,
    pub history_interval: Option<TelemetryInterval>,
    pub collected_from: Option<String>,
    pub collected_until: Option<String>,
    pub entries: Vec<QueryRuntimeFragmentEntry<Ref>>,
}

/// Per-fragment native wait statistics never imply an ordering or a combined distribution across fragments.
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct QueryWaitFragmentEntry<Ref> {
    pub reference: Ref,
    pub native: NativeMeasurementKey,
    pub category: String,
    pub category_description: Option<String>,
    pub outcome_description: Option<String>,
    pub unit: RuntimeMetricUnit,
    pub metrics: Vec<Metric>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct QueryWaitFragmentReport<Ref, Read, Capture, Coverage> {
    pub source: String,
    pub source_state: SourceState,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub selected_rows: Option<u32>,
    pub observed_rows: u32,
    pub read_complete: bool,
    /// Original native recording configuration is independent of body completeness and interval coverage.
    pub capture: Option<Capture>,
    pub interval_coverage: Option<Coverage>,
    pub references_complete: Option<bool>,
    pub presentation_limited: bool,
    /// Indivisible original metadata stays absent after sharing/withdrawal.
    pub read: Option<Box<Read>>,
    pub history_interval: Option<TelemetryInterval>,
    pub collected_from: Option<String>,
    pub collected_until: Option<String>,
    pub entries: Vec<QueryWaitFragmentEntry<Ref>>,
}
