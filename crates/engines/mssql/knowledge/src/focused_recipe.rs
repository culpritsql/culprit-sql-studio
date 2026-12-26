//! SQL Server focused acquisition kinds and their execution requirements.
use crate::{dataset::MssqlDataset, facts::MssqlFact};
use culprit_model::{i18n::Message, message};
pub use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_protocol::{
    collector_diagnostics::WholePoll,
    own_recipes::{OwnRecipes, RecipeRules},
};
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
    pub recipe: RecipeRules,
    /// What stays unknown when the login lacks the right that the read declares, and what is known all the same.
    pub missing_right: Option<fn() -> Message>,
}

impl<Request, Source, Row> OwnRecipes for MssqlFact<Request, Source, Row> {
    type Recipe = MssqlFocusedRecipeKind;

    fn rules(recipe: MssqlFocusedRecipeKind) -> RecipeRules {
        rules(recipe).recipe
    }
}

pub fn missing_right(kind: MssqlFocusedRecipeKind) -> Option<Message> {
    rules(kind).missing_right.map(|render| render())
}

/// How many tasks of the query waited for a page, or that the follow-up didn't see all of them. Then how many other
/// requests of the poll the question had no room for.
pub(crate) fn waiting_tasks(found: Option<u32>, left_out: u32) -> Message {
    let finding = match found {
        Some(0) => message!("view.page_tasks.none_waited"),
        Some(n) => message!("view.page_tasks.waited", n = n, count = culprit_model::format::count(f64::from(n))),
        None => message!("view.page_tasks.partly_seen"),
    };
    if left_out == 0 {
        return finding;
    }
    let count = culprit_model::format::count(f64::from(left_out));
    message!("view.page_tasks.left_out", finding = finding, count = count)
}

pub const fn rules(kind: MssqlFocusedRecipeKind) -> FocusedRules {
    match kind {
        MssqlFocusedRecipeKind::PageWait => FocusedRules {
            dataset: MssqlDataset::PageWaitTargets,
            recipe: RecipeRules { cost_receipt: true, shared_execution: true, whole_poll: Some(WholePoll::Latest) },
            missing_right: None,
        },
        MssqlFocusedRecipeKind::PageWaitTasks => FocusedRules {
            dataset: MssqlDataset::PageWaitTargets,
            recipe: RecipeRules { cost_receipt: true, shared_execution: false, whole_poll: Some(WholePoll::First) },
            missing_right: Some(|| message!("view.page_tasks.missing_right")),
        },
        MssqlFocusedRecipeKind::PageWaitWriters => FocusedRules {
            dataset: MssqlDataset::PageWaitWriters,
            recipe: RecipeRules { cost_receipt: true, shared_execution: false, whole_poll: None },
            missing_right: None,
        },
        MssqlFocusedRecipeKind::PageTaskHolders => FocusedRules {
            dataset: MssqlDataset::PageTaskHolders,
            recipe: RecipeRules { cost_receipt: true, shared_execution: false, whole_poll: None },
            missing_right: Some(|| message!("view.page_holders.missing_right")),
        },
        MssqlFocusedRecipeKind::RequestMemory => FocusedRules {
            dataset: MssqlDataset::CurrentRequestMemory,
            recipe: RecipeRules { cost_receipt: true, shared_execution: false, whole_poll: Some(WholePoll::Latest) },
            missing_right: None,
        },
        MssqlFocusedRecipeKind::CompilationAdmission => FocusedRules {
            dataset: MssqlDataset::CompilerAdmission,
            recipe: RecipeRules { cost_receipt: true, shared_execution: true, whole_poll: Some(WholePoll::Latest) },
            missing_right: None,
        },
        MssqlFocusedRecipeKind::CacheEntryMemory => FocusedRules {
            dataset: MssqlDataset::CacheEntryMemory,
            recipe: RecipeRules { cost_receipt: false, shared_execution: false, whole_poll: None },
            missing_right: Some(|| message!("view.cache_entry_memory.missing_right")),
        },
        MssqlFocusedRecipeKind::TableMemory => FocusedRules {
            dataset: MssqlDataset::TableMemory,
            recipe: RecipeRules { cost_receipt: false, shared_execution: false, whole_poll: None },
            missing_right: None,
        },
        MssqlFocusedRecipeKind::ColumnstoreRowgroups => FocusedRules {
            dataset: MssqlDataset::ColumnstoreRowgroups,
            recipe: RecipeRules { cost_receipt: false, shared_execution: false, whole_poll: None },
            missing_right: None,
        },
        MssqlFocusedRecipeKind::FullTextPopulations => FocusedRules {
            dataset: MssqlDataset::FullTextPopulations,
            recipe: RecipeRules { cost_receipt: false, shared_execution: false, whole_poll: None },
            missing_right: None,
        },
    }
}
