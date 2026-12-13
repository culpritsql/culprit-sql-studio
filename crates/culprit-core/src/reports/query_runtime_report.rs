//! Exact original runtime fragments retain native endpoints independently of any workload aggregation.

#[cfg(test)]
export_bindings!(QueryRuntimeFragmentEntry, QueryRuntimeFragmentReport,);

use culprit_mssql::query_store::page_server_reads::PageServerReadStatistics;

use crate::telemetry::*;
use culprit_model::coverage::SourceState;
use culprit_model::runtime_measurement::NativeMeasurementKey;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_mssql::query_store::runtime_fragments::QueryRuntimeFragmentMetric;

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
pub struct QueryRuntimeFragmentEntry {
    pub reference: CapturedRecordReference,
    pub native: NativeMeasurementKey,
    pub executions: String,
    /// Original native execution timestamps; source semantics stay separate from acquisition clocks.
    pub first_execution_at: Option<String>,
    pub last_execution_at: Option<String>,
    pub metrics: Vec<QueryRuntimeFragmentMetric>,
    /// Existing five native page-server statistics retain their independent availability and units.
    pub page_server_reads: Option<Box<PageServerReadStatistics>>,
    pub page_server_explanation:
        Option<Box<culprit_mssql::query_store::page_server_reads::report::PageServerReadExplanation>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
pub struct QueryRuntimeFragmentReport {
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
    pub read: Option<Box<CapturedReadRef>>,
    pub description: Option<Box<CollectionDescription>>,
    pub collected_from: Option<String>,
    pub collected_until: Option<String>,
    pub entries: Vec<QueryRuntimeFragmentEntry>,
}
