//! SQL Server focused acquisition kinds and their execution requirements.
pub use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;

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
