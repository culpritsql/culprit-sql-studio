//! Native point and statement provenance for SQL Server's retained actual Showplan.

use super::runtime::CachedStatementContext;
use culprit_model::{NativePlanIdentity, NativeQueryIdentity};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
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
}
