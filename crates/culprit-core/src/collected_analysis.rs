//! Offline query analysis retains its authenticated native input; it is not a newly collected database snapshot.

#[cfg(test)]
export_bindings!(CollectedQueryAnalysis, CollectedQueryAnalysisResult,);

use crate::{
    Finding, Workload,
    telemetry::{CollectionDescription, ExportedRecord},
};
use culprit_model::derived_diagnosis::{
    CollectedAnalysisLimitation, CollectedQueryInput, CollectedQueryPopulation, CollectedQueryRuntimeTotals,
};
use culprit_model::{analysis_provenance::AnalysisProvenance, check_evidence::CheckAssessment, finding::LockedCheck};
use serde::Serialize;
use ts_rs::TS;

pub type CollectedAnalysisRecord = culprit_protocol::CollectedAnalysisRecord<ExportedRecord>;
pub type CollectedEvidenceContext = culprit_protocol::CollectedEvidenceContext<CollectionDescription, ExportedRecord>;

/// A partial analysis of the captured application's query observations. It deliberately has no current-server
/// metadata or database-wide health summary. Native outcomes, exact counters and unmapped metrics remain in context.
#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedQueryAnalysis {
    pub context: CollectedEvidenceContext,
    pub requested_population: Option<culprit_model::identity::NativeIdentity>,
    /// Independent results from the same authenticated capture. Their runtime populations are never pooled.
    pub analyses: Vec<CollectedQueryAnalysisResult>,
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
pub struct CollectedQueryAnalysisResult {
    /// Exact counts survive an unavailable time denominator. Totals are confined to this original population.
    pub runtime_totals: Option<CollectedQueryRuntimeTotals>,
    pub population: CollectedQueryPopulation,
    pub query_inputs: Vec<CollectedQueryInput>,
    pub workload: Option<Workload>,
    pub findings: Vec<Finding>,
    pub assessments: Vec<CheckAssessment>,
    pub locked: Vec<LockedCheck>,
    pub limitations: Vec<CollectedAnalysisLimitation>,
    pub provenance: Option<AnalysisProvenance>,
}
