//! Offline query analysis retains its authenticated native input; it is not a newly collected database snapshot.
pub use culprit_protocol::{CollectedEvidenceMetrics, EvidenceGap, EvidenceGapReason};

use crate::{
    AnalysisProvenance, CheckAssessment, Finding, LockedCheck, Workload,
    telemetry::{CollectionDescription, ExportedRecord},
};
pub use culprit_model::derived_diagnosis::{
    CollectedAnalysisLimit, CollectedAnalysisLimitation, CollectedQueryInput, CollectedQueryPopulation,
    CollectedQueryRuntimeTotals, CollectedRuntimeTimeTotal,
};
use serde::Serialize;
use ts_rs::TS;

pub type CollectedAnalysisRecord = culprit_protocol::CollectedAnalysisRecord<ExportedRecord>;
pub type CollectedEvidenceContext = culprit_protocol::CollectedEvidenceContext<CollectionDescription, ExportedRecord>;

/// A partial analysis of the captured application's query observations. It deliberately has no current-server
/// metadata or database-wide health summary. Native outcomes, exact counters and unmapped metrics remain in context.
#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
pub struct CollectedQueryAnalysis {
    pub context: CollectedEvidenceContext,
    pub requested_population: Option<crate::telemetry::NativeIdentity>,
    /// Independent results from the same authenticated capture. Their runtime populations are never pooled.
    pub analyses: Vec<CollectedQueryAnalysisResult>,
}

#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
