//! SQL Server focused acquisition kinds and their execution requirements.
use crate::dataset::MssqlDataset;
pub use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
pub mod diagnostic;

pub fn page_recipe(investigation: culprit_protocol::PageInvestigation) -> MssqlFocusedRecipeKind {
    use culprit_protocol::PageInvestigation;
    match investigation {
        PageInvestigation::Wait => MssqlFocusedRecipeKind::PageWait,
        PageInvestigation::Tasks => MssqlFocusedRecipeKind::PageWaitTasks,
        PageInvestigation::Writers => MssqlFocusedRecipeKind::PageWaitWriters,
        PageInvestigation::Holders => MssqlFocusedRecipeKind::PageTaskHolders,
    }
}

/// A target and an activity question must choose the same native dataset as the recipe.
pub fn dataset(kind: MssqlFocusedRecipeKind) -> MssqlDataset {
    match kind {
        MssqlFocusedRecipeKind::PageWait | MssqlFocusedRecipeKind::PageWaitTasks => MssqlDataset::PageWaitTargets,
        MssqlFocusedRecipeKind::PageWaitWriters => MssqlDataset::PageWaitWriters,
        MssqlFocusedRecipeKind::PageTaskHolders => MssqlDataset::PageTaskHolders,
        MssqlFocusedRecipeKind::RequestMemory => MssqlDataset::CurrentRequestMemory,
        MssqlFocusedRecipeKind::CompilationAdmission => MssqlDataset::CompilerAdmission,
        MssqlFocusedRecipeKind::CacheEntryMemory => MssqlDataset::CacheEntryMemory,
        MssqlFocusedRecipeKind::TableMemory => MssqlDataset::TableMemory,
        MssqlFocusedRecipeKind::ColumnstoreRowgroups => MssqlDataset::ColumnstoreRowgroups,
        MssqlFocusedRecipeKind::FullTextPopulations => MssqlDataset::FullTextPopulations,
    }
}

pub const fn allows_cost_receipt(kind: MssqlFocusedRecipeKind) -> bool {
    match kind {
        MssqlFocusedRecipeKind::PageWait
        | MssqlFocusedRecipeKind::PageWaitWriters
        | MssqlFocusedRecipeKind::PageTaskHolders
        | MssqlFocusedRecipeKind::RequestMemory
        | MssqlFocusedRecipeKind::CompilationAdmission
        | MssqlFocusedRecipeKind::PageWaitTasks => true,
        MssqlFocusedRecipeKind::CacheEntryMemory
        | MssqlFocusedRecipeKind::TableMemory
        | MssqlFocusedRecipeKind::ColumnstoreRowgroups
        | MssqlFocusedRecipeKind::FullTextPopulations => false,
    }
}

pub fn permits_shared_execution(kind: MssqlFocusedRecipeKind) -> bool {
    matches!(kind, MssqlFocusedRecipeKind::PageWait | MssqlFocusedRecipeKind::CompilationAdmission)
}

pub const fn requires_original_population(kind: MssqlFocusedRecipeKind) -> bool {
    matches!(kind, MssqlFocusedRecipeKind::PageWaitTasks)
}
