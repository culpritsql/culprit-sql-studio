//! Explanations retain the original runtime/plan identity. Remote read statistics establish no current owner.
#[cfg(test)]
export_bindings!(
    PageServerReadEntryIdentity,
    PageServerReadEntry,
    PageServerReadReport,
    CollectedPageServerReadsAnalysis,
);

use crate::{
    collected_analysis::CollectedEvidenceContext,
    telemetry::{CapturedReadRef, CapturedRecordReference},
};
use culprit_model::{
    coverage::SourceState,
    identity::{NativeIdentity, NativePlanIdentity},
    runtime_measurement::NativeMeasurementKey,
};
use culprit_mssql::query_store::page_server_reads::PageServerReadAvailability;
use culprit_mssql::query_store::statement_report::QueryStoreStatementExplanation;
use culprit_mssql_portable::reports::compilation::QueryStoreDefinitionRead;
use culprit_protocol::ReferenceCoverage;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_mssql::query_store::page_server_reads::report::PageServerReadExplanation;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
pub enum PageServerReadEntryIdentity {
    RuntimeFragment {
        reference: Box<CapturedRecordReference>,
        native: Box<NativeMeasurementKey>,
    },
    RecordedPlan {
        query_label: String,
        plan_label: String,
        native_plan: Option<Box<NativePlanIdentity>>,
        native_fragment: Option<Box<NativeIdentity>>,
        native_fragments: String,
        execution_type: Option<String>,
    },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
pub struct PageServerReadEntry {
    pub identity: PageServerReadEntryIdentity,
    pub executions: String,
    pub explanation: PageServerReadExplanation,
    /// Optional independently authenticated original query definition; native statistics remain unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement: Option<Box<QueryStoreStatementExplanation>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
pub struct PageServerReadReport {
    pub source: String,
    /// Original source capability, distinct from whether any selected execution rows exist.
    pub availability: Option<PageServerReadAvailability>,
    /// Archive completeness is limited to the selected retained rows; scan completeness to its retained plans.
    pub read_complete: bool,
    pub selected_rows: Option<u32>,
    pub observed_rows: u32,
    pub presentation_limited: bool,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<PageServerReadEntry>,
    /// Original runtime capture/source and stream counts, retained once for all captured row positions.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub runtime_read: Option<Box<CapturedReadRef>>,
    /// Original semantic/native reference coverage, independent of this archive body's read completeness.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub reference_coverage: Option<Box<ReferenceCoverage>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub definition_read: Option<Box<QueryStoreDefinitionRead>>,
}

#[derive(Serialize, TS, Clone, Debug)]
pub struct CollectedPageServerReadsAnalysis {
    pub context: CollectedEvidenceContext,
    /// Original definition source, complete native rows, receipts, gaps and archive acquisition bounds.
    pub definition_context: Option<Box<CollectedEvidenceContext>>,
    pub report: PageServerReadReport,
}
