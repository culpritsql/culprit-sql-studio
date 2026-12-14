//! Original observations from one connected statement cache and its selected execution authority.
use super::DefinitionRead;
use crate::plan_cache::{
    definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition},
    runtime::{CachedStatementContext, CachedStatementRuntime},
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{DatasetFields, LocalResourceReadScope, NativeReadContext};
pub const RETAINED_PLANS_SOURCE: &str = "retained_plans";
pub const CACHED_RUNTIME_READ_SOURCE: &str = "statement-runtime-cache";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheRead {
    StatementGrants,
    Runtime,
    Definitions,
    RetainedPlans,
}
impl CacheRead {
    /// Retained plans have a shared dataset. All other cache families use the installed native namespace.
    pub const fn native_dataset(self) -> Option<MssqlDataset> {
        match self {
            Self::StatementGrants => Some(MssqlDataset::StatementGrants),
            Self::Runtime => Some(MssqlDataset::CachedRuntime),
            Self::Definitions => Some(MssqlDataset::CachedDefinitions),
            Self::RetainedPlans => None,
        }
    }

    pub const fn dataset(self) -> DatasetFields<MssqlDataset> {
        match self.native_dataset() {
            Some(native) => DatasetFields::Native(native),
            None => DatasetFields::RetainedPlans,
        }
    }

    pub fn from_dataset(dataset: DatasetFields<MssqlDataset>) -> Option<Self> {
        [Self::StatementGrants, Self::Runtime, Self::Definitions, Self::RetainedPlans]
            .into_iter()
            .find(|read| read.dataset() == dataset)
    }

    pub fn source(self) -> &'static str {
        match self {
            Self::StatementGrants => crate::read_sources::activity::STATEMENT_GRANTS.id,
            Self::Runtime | Self::Definitions => crate::read_sources::query_store::PLAN_CACHE.id,
            Self::RetainedPlans => RETAINED_PLANS_SOURCE,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::StatementGrants => self.source(),
            Self::Runtime => CACHED_RUNTIME_READ_SOURCE,
            Self::Definitions => "cached-definitions-state",
            Self::RetainedPlans => "retained-plans-state",
        }
    }
}
pub struct CacheHeader {
    pub read: CacheRead,
    pub context: NativeReadContext,
}
pub enum CacheRow {
    StatementGrants(Box<crate::plan_cache::grants::StatementGrantStatistics>),
    Runtime(Box<CachedStatementRuntime>),
    Definition(Box<DefinitionRead<MssqlCachedDefinition>>),
    Retained(Box<DefinitionRead<MssqlRetainedPlanDefinition>>),
}
pub struct CacheFocus {
    pub statement: CachedStatementContext,
    pub owner: LocalResourceReadScope,
}
