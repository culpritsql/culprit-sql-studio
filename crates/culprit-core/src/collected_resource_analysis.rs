//! Explanations over an authenticated resource capture retain the native rows once, without creating a database.

use crate::{
    collected_analysis::CollectedEvidenceContext,
    telemetry::{CollectionDescription, ExportedRecord},
};
use culprit_mssql::request_work::page_waits::report::PageWaitReport;
use serde::Serialize;
use ts_rs::TS;

pub type CollectedResourceAnalysis<Report> =
    culprit_protocol::collected_analysis::CollectedResourceAnalysis<CollectionDescription, ExportedRecord, Report>;

#[cfg(test)]
export_bindings!(
    CollectedPageWaitAnalysis,
    CollectedCacheEntryMemoryAnalysis,
    CollectedCompilationAnalysis,
    CollectedMaintenanceBlockingAnalysis,
    CollectedJobsAnalysis,
    CollectedCompletedSpillAnalysis,
);

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedPageWaitAnalysis {
    pub context: CollectedEvidenceContext,
    /// Optional original Activity evidence, retained once and independently from the later page lookup.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub activity_context: Option<CollectedEvidenceContext>,
    pub report: PageWaitReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedCacheEntryMemoryAnalysis {
    pub context: CollectedEvidenceContext,
    pub baseline_context: Option<CollectedEvidenceContext>,
    pub report: culprit_mssql_portable::reports::cache_memory::CacheEntryMemoryReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedCompilationAnalysis {
    pub context: CollectedEvidenceContext,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub baseline_context: Option<CollectedEvidenceContext>,
    pub report: culprit_mssql::query_store::compilation::report::CompilationReport,
    /// Independently authenticated original definitions. Neither its runtime interval nor its client read clocks
    /// replace the native compiler acquisition bounds or baseline receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub definition_context: Option<Box<CollectedEvidenceContext>>,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedMaintenanceBlockingAnalysis {
    pub maintenance_context: CollectedEvidenceContext,
    pub blocking_context: CollectedEvidenceContext,
    pub report: crate::MaintenanceBlockingReport,
}

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedJobsAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: crate::JobsReport,
    pub section: culprit_model::JobsSection<culprit_model::JobEntryRow>,
}

/// Each source keeps its own authenticated capture, clocks, read work and warehouse gaps.
#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedCompletedSpillAnalysis {
    pub context: CollectedEvidenceContext,
    pub definition_context: Option<CollectedEvidenceContext>,
    pub report: culprit_mssql::plan_cache::runtime::spills_report::CompletedSpillReport,
}
