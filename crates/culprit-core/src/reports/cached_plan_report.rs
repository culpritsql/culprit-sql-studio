//! The closed roster binds portable plan results and native identities at the capture boundary.
#[cfg(test)]
export_bindings!(CollectedCachedPlanAnalysis, CachedPlanIdentity);

use crate::collected_analysis::CollectedEvidenceContext;
use culprit_model::identity::NativePlanIdentity;
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;
use culprit_portable_roster::BuiltinPlan;
use culprit_protocol::reports::cached_plans;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub type CachedPlanReport = cached_plans::CachedPlanReport<CachedPlanIdentity, BuiltinPlan>;
pub type CachedPlanEntry = cached_plans::CachedPlanEntry<CachedPlanIdentity, BuiltinPlan>;

#[derive(Serialize, TS, Clone, Debug)]
pub struct CollectedCachedPlanAnalysis {
    pub context: CollectedEvidenceContext,
    pub report: CachedPlanReport,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
pub enum CachedPlanIdentity {
    Mssql(CachedStatementIdentity),
    Native(NativePlanIdentity),
}
