//! A retained-plan lookup scoped to the source and statement identities supplied by the caller.
use crate::{CollectionTarget, valid_key};
use culprit_model::{Error, NativePlanIdentity, NativeQueryIdentity, Result, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
pub struct RetainedActualPlanRequest {
    pub query_id: String,
    pub plan_id: Option<String>,
    pub expected_target: Option<CollectionTarget>,
    pub expected_query: Option<NativeQueryIdentity>,
    pub expected_plan: Option<NativePlanIdentity>,
}

impl RetainedActualPlanRequest {
    pub fn is_valid(&self) -> bool {
        valid_key(&self.query_id)
            && self
                .expected_target
                .as_ref()
                .is_none_or(|target| matches!(target, CollectionTarget::Database(_)) && target.is_valid())
            && !self.query_id.trim().is_empty()
            && self.plan_id.as_deref().is_none_or(|id| valid_key(id) && !id.trim().is_empty())
            && self.expected_query.as_ref().is_none_or(|query| query.is_valid() && query.query_id == self.query_id)
            && self.expected_plan.as_ref().is_none_or(|plan| {
                plan.is_valid()
                    && self.plan_id.as_ref() == Some(&plan.plan_id)
                    && plan.query.query_id == self.query_id
                    && self.expected_query.as_ref().is_none_or(|query| query == &plan.query)
            })
    }

    pub fn validate(&self) -> Result<()> {
        if self.is_valid() { Ok(()) } else { Err(Error::invalid(t!("plan.retained.invalid_request"))) }
    }
}

/// Native point and statement provenance for a retained actual plan, answered by the engine that owns it.
pub trait OwnRetainedPlan {
    fn owner(&self) -> culprit_model::EngineId;
    fn is_valid(&self) -> bool;
    fn matches_request(&self, request: &RetainedActualPlanRequest) -> bool;
}
