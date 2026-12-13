//! Derived plan analysis refers to authenticated definitions; original SQL and XML remain in the evidence context.

#[cfg(test)]
export_bindings!(
    CollectedCachedPlanAnalysis,
    CachedPlanReport,
    CachedPlanEntry,
    CachedPlanLimitation,
    CachedPlanIdentity,
    CachedPlanPayload,
    CachedPlanLimit,
);

use culprit_mssql_portable::reports::statements::CachedStatementIdentity;

use crate::collected_analysis::CollectedEvidenceContext;
use culprit_model::coverage::SourceOutcome;
use culprit_model::i18n::ReportText;
use culprit_model::{identity::NativePlanIdentity, plan::PayloadUnavailable};
use culprit_portable_roster::BuiltinPlan as Plan;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, TS, Clone, Debug)]
pub struct CollectedCachedPlanAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: CachedPlanReport,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct CachedPlanReport {
    pub sources: Vec<SourceOutcome>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<CachedPlanEntry>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct CachedPlanEntry {
    pub source: String,
    pub definition_key: String,
    pub definition_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub identity: Option<CachedPlanIdentity>,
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
pub enum CachedPlanIdentity {
    Mssql(CachedStatementIdentity),
    Native(NativePlanIdentity),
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
