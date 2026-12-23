//! A focused native closure preserves its original binding separately from the point's evidence.
use super::maintenance_progress_report::{MaintenanceProgressEntry, MaintenanceProgressReport};
use crate::{
    BlockingObservation, DiagnosticEvidenceRef, NativeReadContext, activity::BlockingClosureDescription,
    blocking::Blocking, maintenance::MaintenanceReport,
};
use culprit_model::{
    coverage::SourceState,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
};
use culprit_model::{i18n::ReportText, reports::blocking_explanations::BlockingExplanation};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Same-point native blocking/output explanation, separate from resource modes, acquiring SQL and current actions.
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct OutputBlockingReport<Relation> {
    pub evidence: crate::blocking::output::OutputBlockingEvidence<Relation>,
    pub summary: String,
    pub explanations: Vec<BlockingExplanation>,
    pub limitations: Vec<ReportText>,
}

/// The native proof and its wording remain separate from the general blocking graph and from current action authority.
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MetadataQueueReport<Resource, Candidate> {
    pub evidence: crate::blocking::queue::MetadataQueueEvidence<Resource, Candidate>,
    #[ts(as = "String")]
    pub summary: ReportText,
    pub explanations: Vec<BlockingExplanation>,
    pub limitations: Vec<ReportText>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct BlockingReport<Lock, Progress, Queue, Output> {
    pub source: String,
    pub context: NativeReadContext,
    pub source_state: SourceState,
    pub source_reason: Option<ReportText>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub original: DiagnosticEvidenceRef,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub request_end: BlockingRequestState,
    pub closure: BlockingClosureDescription,
    pub relationships: Vec<BlockingObservation>,
    pub blocking: Option<Box<Blocking<Lock>>>,
    pub maintenance: Option<Box<MaintenanceReport>>,
    /// Progress for the original waiter, independently timed from the observed edges.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub maintenance_progress: Option<Box<Progress>>,
    pub metadata_queue: Queue,
    pub output_retention: Output,
    #[ts(as = "String")]
    pub title: ReportText,
    pub summary: ReportText,
    pub limitations: Vec<ReportText>,
    pub investigation: ReportText,
    pub verify: ReportText,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct MaintenanceBlockingReport<Lock, Command, Wait, Queue, Output> {
    pub original: DiagnosticEvidenceRef,
    /// Absent when the original point was not observed or its warehouse row is missing.
    pub maintenance_observation: Option<DiagnosticEvidenceRef>,
    pub maintenance: Box<MaintenanceProgressReport<Command, Wait>>,
    pub blocking: Box<BlockingReport<Lock, MaintenanceProgressEntry<Command, Wait>, Queue, Output>>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
}
