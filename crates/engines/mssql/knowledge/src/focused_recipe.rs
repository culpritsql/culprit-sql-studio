//! SQL Server focused acquisition kinds and their execution requirements.
use serde::{Deserialize, Serialize};
use ts_rs::TS;
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MssqlFocusedRecipeKind {
    PageWait,
    PageWaitWriters,
    PageTaskHolders,
    RequestMemory,
    CompilationAdmission,
    PageWaitTasks,
    CacheEntryMemory,
    TableMemory,
    ColumnstoreRowgroups,
    FullTextPopulations,
}

impl MssqlFocusedRecipeKind {
    pub const fn allows_cost_receipt(self) -> bool {
        match self {
            Self::PageWait
            | Self::PageWaitWriters
            | Self::PageTaskHolders
            | Self::RequestMemory
            | Self::CompilationAdmission
            | Self::PageWaitTasks => true,
            Self::CacheEntryMemory | Self::TableMemory | Self::ColumnstoreRowgroups | Self::FullTextPopulations => {
                false
            }
        }
    }

    pub fn permits_shared_execution(self) -> bool {
        matches!(self, Self::PageWait | Self::CompilationAdmission)
    }

    pub const fn requires_original_population(self) -> bool {
        matches!(self, Self::PageWaitTasks)
    }
}
