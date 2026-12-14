//! A retained plan's current statement relation and read provenance do not establish a historical execution group.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_mssql::plan_cache::retained::RetainedPlanProvenance;
use culprit_protocol::RetainedActualPlanRequest;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct RetainedActualPlan {
    pub plan: culprit_portable_roster::BuiltinPlan,
    pub provenance: RetainedPlanProvenance,
}

impl RetainedActualPlan {
    pub fn is_valid(&self) -> bool {
        self.provenance.is_valid()
            && self.plan.kind == culprit_model::plan::PlanKind::Actual
            && self.plan.engine == self.provenance.read.target.engine()
    }

    /// A valid retained plan is still independent evidence until its native selectors match this lookup.
    pub fn matches_request(&self, request: &RetainedActualPlanRequest) -> bool {
        self.is_valid()
            && <dyn crate::NativeEngineSpec>::with_engine(&self.plan.engine, |spec| {
                spec.retained_plan_matches_request(&self.provenance, request)
            })
    }
}

#[cfg(test)]
mod tests;
