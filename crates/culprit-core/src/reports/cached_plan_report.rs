//! The closed roster binds portable plan results and native identities at the capture boundary.
#[cfg(test)]
export_bindings!(CollectedCachedPlanAnalysis, CachedPlanIdentity);

use crate::collected_analysis::CollectedEvidenceContext;
use culprit_model::identity::NativePlanIdentity;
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

culprit_knowledge_roster::engine_cached_statements! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
    #[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
    pub enum CachedPlanIdentity {
        // A plan that the server kept by itself, in the form that several engines share.
        Native(NativePlanIdentity),
    }
}
