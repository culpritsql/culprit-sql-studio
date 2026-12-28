//! Explanations over an authenticated resource capture retain the native rows once, without creating a database.

use crate::{
    collected_analysis::CollectedEvidenceContext,
    telemetry::{CollectionDescription, ExportedRecord},
};
use serde::Serialize;
use ts_rs::TS;

pub type CollectedResourceAnalysis<Report> =
    culprit_protocol::collected_analysis::CollectedResourceAnalysis<CollectionDescription, ExportedRecord, Report>;

#[cfg(test)]
export_bindings!(CollectedEngineReport, CollectedMaintenanceBlockingAnalysis, CollectedJobsAnalysis);

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CollectedEngineReport<Report = crate::EngineReport> {
    pub context: CollectedEvidenceContext,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub activity_context: Option<CollectedEvidenceContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub baseline_context: Option<CollectedEvidenceContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub definition_context: Option<Box<CollectedEvidenceContext>>,
    pub report: Report,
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
