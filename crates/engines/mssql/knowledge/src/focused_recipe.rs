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

/// What a focused question means for the recipes that ask it. Every column is required.
pub struct FocusedRules {
    /// A target and an activity question must choose the same native dataset as the recipe.
    pub dataset: MssqlDataset,
    /// Whether a measured run of the question counts as its cost receipt.
    pub cost_receipt: bool,
    /// Whether the question can also run on the shared resource its participant belongs to.
    pub shared_execution: bool,
    /// Whether the question covers the original capture's whole population, which can be asked about only once.
    pub original_population: bool,
}

pub const fn rules(kind: MssqlFocusedRecipeKind) -> FocusedRules {
    match kind {
        MssqlFocusedRecipeKind::PageWait => FocusedRules {
            dataset: MssqlDataset::PageWaitTargets,
            cost_receipt: true,
            shared_execution: true,
            original_population: false,
        },
        MssqlFocusedRecipeKind::PageWaitTasks => FocusedRules {
            dataset: MssqlDataset::PageWaitTargets,
            cost_receipt: true,
            shared_execution: false,
            original_population: true,
        },
        MssqlFocusedRecipeKind::PageWaitWriters => FocusedRules {
            dataset: MssqlDataset::PageWaitWriters,
            cost_receipt: true,
            shared_execution: false,
            original_population: false,
        },
        MssqlFocusedRecipeKind::PageTaskHolders => FocusedRules {
            dataset: MssqlDataset::PageTaskHolders,
            cost_receipt: true,
            shared_execution: false,
            original_population: false,
        },
        MssqlFocusedRecipeKind::RequestMemory => FocusedRules {
            dataset: MssqlDataset::CurrentRequestMemory,
            cost_receipt: true,
            shared_execution: false,
            original_population: false,
        },
        MssqlFocusedRecipeKind::CompilationAdmission => FocusedRules {
            dataset: MssqlDataset::CompilerAdmission,
            cost_receipt: true,
            shared_execution: true,
            original_population: false,
        },
        MssqlFocusedRecipeKind::CacheEntryMemory => FocusedRules {
            dataset: MssqlDataset::CacheEntryMemory,
            cost_receipt: false,
            shared_execution: false,
            original_population: false,
        },
        MssqlFocusedRecipeKind::TableMemory => FocusedRules {
            dataset: MssqlDataset::TableMemory,
            cost_receipt: false,
            shared_execution: false,
            original_population: false,
        },
        MssqlFocusedRecipeKind::ColumnstoreRowgroups => FocusedRules {
            dataset: MssqlDataset::ColumnstoreRowgroups,
            cost_receipt: false,
            shared_execution: false,
            original_population: false,
        },
        MssqlFocusedRecipeKind::FullTextPopulations => FocusedRules {
            dataset: MssqlDataset::FullTextPopulations,
            cost_receipt: false,
            shared_execution: false,
            original_population: false,
        },
    }
}
