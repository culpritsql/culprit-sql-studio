//! Native point and statement provenance for SQL Server's retained actual Showplan.

use super::runtime::CachedStatementContext;
use culprit_model::{NativePlanIdentity, NativeQueryIdentity};
use culprit_protocol::{CollectionTarget, NativeReadContext, RetainedActualPlanRequest, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct RetainedPlanProvenance {
    pub read: NativeReadContext,
    pub statement: CachedStatementContext,
    /// A source-established CURRENT statement relation; it does not transfer historical runtime or schema facts.
    pub query: Option<NativeQueryIdentity>,
    pub native_plan: Option<NativePlanIdentity>,
}

impl RetainedPlanProvenance {
    pub fn is_valid(&self) -> bool {
        self.read.is_valid()
            && matches!(self.read.target, CollectionTarget::Database(_))
            && matches!(self.read.partition, SourcePartition::InstanceLocal { .. })
            && self.statement.is_valid()
            && self.statement.identity.has_plan_handle()
            && self.statement.identity.has_sql_handle()
            && self.query.as_ref().is_none_or(NativeQueryIdentity::is_valid)
            && self.native_plan.as_ref().is_none_or(|plan| plan.is_valid() && self.query.as_ref() == Some(&plan.query))
    }

    pub fn matches_request(&self, request: &RetainedActualPlanRequest) -> bool {
        if !self.is_valid() || !request.is_valid() || self.read.target.engine() != crate::ID {
            return false;
        }
        let Some(query) = &self.query else { return false };
        query.query_id == request.query_id
            && request.expected_query.as_ref().is_none_or(|expected| expected == query)
            && request
                .plan_id
                .as_ref()
                .is_none_or(|id| self.native_plan.as_ref().is_some_and(|plan| &plan.plan_id == id))
            && request.expected_plan.as_ref().is_none_or(|expected| self.native_plan.as_ref() == Some(expected))
            && request.expected_target.as_ref().is_none_or(|target| {
                target
                    .telemetry_id()
                    .is_ok_and(|expected| self.read.target.telemetry_id().is_ok_and(|current| current == expected))
            })
    }
}

impl culprit_protocol::OwnRetainedPlan for RetainedPlanProvenance {
    fn owner(&self) -> culprit_model::EngineId {
        self.read.target.engine()
    }

    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }

    fn matches_request(&self, request: &RetainedActualPlanRequest) -> bool {
        Self::matches_request(self, request)
    }
}
