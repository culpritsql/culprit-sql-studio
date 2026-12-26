//! Original observations from one connected statement cache and its selected execution authority.
use super::DefinitionRead;
use crate::dataset::LocalResourceRead;
use crate::plan_cache::{
    definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition, MssqlStatementPlan},
    runtime::{CachedStatementContext, CachedStatementIdentity, CachedStatementLocator, CachedStatementRuntime},
};
use crate::source_read::statement_definitions::STATEMENT_DEFINITIONS_SOURCE;
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};
use culprit_protocol::{DatasetFields, LocalResourceReadScope, NativeReadContext};
pub const RETAINED_PLANS_SOURCE: &str = "retained_plans";
pub const CACHED_RUNTIME_READ_SOURCE: &str = "statement-runtime-cache";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheRead {
    StatementGrants,
    Runtime,
    Definitions,
    /// The texts and plans of the statements that a question names.
    StatementDefinitions,
    RetainedPlans,
}
impl CacheRead {
    /// Retained plans have a shared dataset. All other cache families use the installed native namespace.
    pub const fn native_dataset(self) -> Option<MssqlDataset> {
        match self {
            Self::StatementGrants => Some(MssqlDataset::StatementGrants),
            Self::Runtime => Some(MssqlDataset::CachedRuntime),
            Self::Definitions | Self::StatementDefinitions => Some(MssqlDataset::CachedDefinitions),
            Self::RetainedPlans => None,
        }
    }

    pub const fn dataset(self) -> DatasetFields<MssqlDataset> {
        match self.native_dataset() {
            Some(native) => DatasetFields::Native(native),
            None => DatasetFields::RetainedPlans,
        }
    }

    /// Whether a capture of all statements says whether their database is writable.
    pub fn records_role(self) -> bool {
        LocalResourceRead::for_dataset(self.dataset()).is_some()
    }

    /// The question that this read answers, if it can be asked about single statements.
    pub const fn question(self) -> Option<MssqlQuestion> {
        match self {
            Self::StatementDefinitions => Some(MssqlQuestion::StatementDefinitions),
            Self::RetainedPlans => Some(MssqlQuestion::RelationalInputContext),
            Self::StatementGrants | Self::Runtime | Self::Definitions => None,
        }
    }

    /// The read of all statements. A read of single ones shares its dataset.
    pub fn from_dataset(dataset: DatasetFields<MssqlDataset>) -> Option<Self> {
        [Self::StatementGrants, Self::Runtime, Self::Definitions, Self::RetainedPlans]
            .into_iter()
            .find(|read| read.dataset() == dataset)
    }

    pub fn source(self) -> &'static str {
        match self {
            Self::StatementGrants => crate::read_sources::activity::STATEMENT_GRANTS.id,
            Self::Runtime | Self::Definitions => crate::read_sources::query_store::PLAN_CACHE.id,
            Self::StatementDefinitions => STATEMENT_DEFINITIONS_SOURCE,
            Self::RetainedPlans => RETAINED_PLANS_SOURCE,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            // The question expects the capture under the name of its source.
            Self::StatementGrants | Self::StatementDefinitions => self.source(),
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
    StatementPlan(Box<MssqlStatementPlan>),
    Retained(Box<DefinitionRead<MssqlRetainedPlanDefinition>>),
}
impl CacheRow {
    pub fn belongs_to(&self, read: CacheRead) -> bool {
        match self {
            Self::StatementGrants(_) => read == CacheRead::StatementGrants,
            Self::Runtime(_) => read == CacheRead::Runtime,
            Self::Definition(_) => read == CacheRead::Definitions,
            Self::StatementPlan(_) => read == CacheRead::StatementDefinitions,
            Self::Retained(_) => read == CacheRead::RetainedPlans,
        }
    }

    /// The name of a row that the cache can have twice. A question names each of its statements once.
    pub(crate) fn counted_statement(&mut self) -> Option<&mut CachedStatementIdentity> {
        let context = match self {
            Self::StatementPlan(_) => return None,
            Self::StatementGrants(row) => &mut row.context,
            Self::Runtime(row) => &mut row.context,
            Self::Definition(read) => &mut read.definition.context,
            Self::Retained(read) => &mut read.definition.context,
        };
        Some(&mut context.identity)
    }
}
/// What a question asks the cache for, and the server that has to answer it.
pub struct CacheFocus {
    pub selected: CacheSelection,
    pub owner: LocalResourceReadScope,
}
pub enum CacheSelection {
    /// The plan that one request ran with, down to the generation.
    Plan(Box<CachedStatementContext>),
    Statements(Vec<CachedStatementLocator>),
}
impl CacheSelection {
    pub fn answers(&self, read: CacheRead) -> bool {
        match self {
            Self::Plan(_) => read == CacheRead::RetainedPlans,
            Self::Statements(_) => read == CacheRead::StatementDefinitions,
        }
    }
}
