//! A retained definition's interpretation travels separately from its original SQL and plan payloads.
use culprit_model::{OriginalDigest, coverage::SourceOutcome, i18n::ReportText, plan::PayloadUnavailable};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct CachedPlanReport<Identity, Plan> {
    pub sources: Vec<SourceOutcome>,
    pub title: ReportText,
    pub summary: ReportText,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<CachedPlanEntry<Identity, Plan>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct CachedPlanEntry<Identity, Plan> {
    pub source: String,
    pub definition_key: String,
    pub definition_version: OriginalDigest,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub identity: Option<Identity>,
    /// The derived operator tree and its existing insights, without another copy of SQL or raw XML.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub plan: Option<Plan>,
    pub limitations: Vec<CachedPlanLimitation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct CachedPlanLimitation {
    pub reason: CachedPlanLimit,
    pub explanation: ReportText,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CachedPlanPayload {
    Statement,
    EstimatedPlan,
    RetainedPlan,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum CachedPlanLimit {
    UnsupportedDefinition,
    PayloadUnavailable { payload: CachedPlanPayload, reason: PayloadUnavailable },
    UnusablePlan,
    MissingActualMeasurements,
    UnknownRelationalInput,
    MissingCurrentPrerequisites,
}
