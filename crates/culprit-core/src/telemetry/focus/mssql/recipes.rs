use serde::{Deserialize, Serialize};
use ts_rs::TS;
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
    pub(crate) const fn allows_cost_receipt(self) -> bool {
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

    pub(crate) fn permits_shared_execution(self) -> bool {
        matches!(self, Self::PageWait | Self::CompilationAdmission)
    }

    pub(crate) const fn requires_original_population(self) -> bool {
        matches!(self, Self::PageWaitTasks)
    }
}
