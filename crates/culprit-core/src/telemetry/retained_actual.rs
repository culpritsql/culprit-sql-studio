//! A retained plan's current statement relation and read provenance do not establish a historical execution group.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use culprit_mssql::plan_cache::retained::RetainedPlanProvenance;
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
        if !self.is_valid() || !request.is_valid() {
            return false;
        }
        let Some(query) = &self.provenance.query else { return false };
        query.query_id == request.query_id
            && request.expected_query.as_ref().is_none_or(|expected| expected == query)
            && request
                .plan_id
                .as_ref()
                .is_none_or(|id| self.provenance.native_plan.as_ref().is_some_and(|plan| &plan.plan_id == id))
            && request
                .expected_plan
                .as_ref()
                .is_none_or(|expected| self.provenance.native_plan.as_ref() == Some(expected))
            && request.expected_target.as_ref().is_none_or(|target| {
                target.telemetry_id().is_ok_and(|expected| {
                    self.provenance.read.target.telemetry_id().is_ok_and(|current| current == expected)
                })
            })
    }
}

#[cfg(test)]
mod tests;
