//! A retained report keeps the original evidence separate from every independently measured population.
use crate::CollectedEvidenceContext;
use culprit_model::derived_diagnosis::{
    CollectedAnalysisLimitation, CollectedQueryInput, CollectedQueryPopulation, CollectedQueryRuntimeTotals,
};
use culprit_model::{analysis_provenance::AnalysisProvenance, check_evidence::CheckAssessment, finding::LockedCheck};
use serde::Serialize;
use ts_rs::TS;

/// A single original acquisition and its typed interpretation. Native rows,
/// acquisition clocks and any missing evidence remain in the context.
#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedResourceAnalysis<Description, Row, Report> {
    pub context: CollectedEvidenceContext<Description, Row>,
    pub report: Report,
}

/// A partial analysis of the captured application's query observations. It deliberately has no current-server
/// metadata or database-wide health summary. Native outcomes, exact counters and unmapped metrics remain in context.
#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedQueryAnalysis<Description, Row, Workload, Finding> {
    pub context: CollectedEvidenceContext<Description, Row>,
    pub requested_population: Option<culprit_model::identity::NativeIdentity>,
    /// Independent results from the same authenticated capture. Their runtime populations are never pooled.
    pub analyses: Vec<CollectedQueryAnalysisResult<Workload, Finding>>,
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model,id=culprit_model::EngineId)]
pub struct CollectedQueryAnalysisResult<Workload, Finding> {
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
