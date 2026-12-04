//! Offline query analysis retains its authenticated native input; it is not a newly collected database snapshot.
pub use culprit_protocol::{CollectedEvidenceMetrics, EvidenceGap, EvidenceGapReason};

use crate::{
    AnalysisProvenance, CheckAssessment, Finding, LockedCheck, Workload,
    telemetry::{CollectionDescription, ExportedRecord, StatementReferences},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub type CollectedAnalysisRecord = culprit_protocol::CollectedAnalysisRecord<ExportedRecord>;
pub type CollectedEvidenceContext = culprit_protocol::CollectedEvidenceContext<CollectionDescription, ExportedRecord>;

#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct CollectedQueryInput {
    pub query_id: String,
    pub references: StatementReferences,
    pub measurements: Vec<crate::telemetry::NativeMeasurementKey>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum CollectedAnalysisLimit {
    MissingCurrentServerMetadata,
    MissingSchema,
    MissingSettings,
    MissingResourceMeasurements,
    MissingQueryDefinition,
    MissingPlanDefinition,
    QueryTextUnavailable,
    PlanUnavailable,
    UnknownStatementOrigin,
    CounterPrecision,
    RuntimeBounds,
    RuntimeDenominatorUnavailable,
    DurationUnavailable,
    MetricNotProjected,
    WaitSemanticsUnavailable,
    WaitCaptureDisabled,
    WaitCaptureUnavailable,
    WaitIntervalCoverageUnverified,
    WaitFamilyIncomplete,
    UnknownWaitCategory,
    WaitWithoutRuntime,
    ExecutableFixPrerequisitesUnknown,
    ExecutionPopulationUnknown,
}

#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct CollectedAnalysisLimitation {
    pub record_id: Option<String>,
    pub reason: CollectedAnalysisLimit,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum CollectedQueryPopulation {
    Unknown,
    Unpartitioned,
    Population { identity: crate::telemetry::NativeIdentity },
}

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

#[derive(Clone, Debug, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum CollectedRuntimeTimeTotal {
    Complete {
        total_ms: f64,
    },
    /// A missing mean, unrepresentable execution multiplier or invalid derived sum cannot become zero cost.
    Incomplete,
}
#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct CollectedQueryRuntimeTotals {
    pub executions: String,
    pub query_identities: String,
    pub duration: CollectedRuntimeTimeTotal,
    pub cpu: CollectedRuntimeTimeTotal,
}
