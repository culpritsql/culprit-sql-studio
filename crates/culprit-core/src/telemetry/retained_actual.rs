//! A retained plan's current statement relation and read provenance do not establish a historical execution group.
#[cfg(test)]
export_bindings!(RetainedActualPlan, EngineRetainedPlan);

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_protocol::{OwnRetainedPlan, RetainedActualPlanRequest};

culprit_knowledge_roster::engine_retained_plans! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(tag = "engine", content = "provenance", rename_all = "lowercase", deny_unknown_fields)]
    #[engine_owners(owner = Self::owner)]
    pub enum EngineRetainedPlan
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
pub struct RetainedActualPlan {
    pub plan: culprit_portable_roster::BuiltinPlan,
    pub provenance: EngineRetainedPlan,
}

impl RetainedActualPlan {
    pub fn is_valid(&self) -> bool {
        self.provenance.is_valid()
            && self.plan.kind == culprit_model::plan::PlanKind::Actual
            && self.provenance.owner().as_ref() == Some(&self.plan.engine)
    }

    /// A valid retained plan is still independent evidence until its native selectors match this lookup.
    pub fn matches_request(&self, request: &RetainedActualPlanRequest) -> bool {
        self.is_valid() && self.provenance.matches_request(request)
    }
}

#[cfg(test)]
mod tests;
