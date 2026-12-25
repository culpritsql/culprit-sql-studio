//! SQL Server focused acquisition kinds and their execution requirements.
use crate::dataset::MssqlDataset;
use culprit_model::{i18n::Message, message};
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
    /// What the login needs before the source answers, if a refusal can name it.
    pub missing_right: Option<fn() -> Message>,
}

pub fn missing_right(kind: MssqlFocusedRecipeKind) -> Option<Message> {
    rules(kind).missing_right.map(|render| render())
}

/// How many tasks of the query waited for a page, or that the follow-up didn't see all of them.
fn waiting_tasks(found: Option<u32>) -> Message {
    match found {
        Some(0) => message!("view.page_tasks.none_waited"),
        Some(n) => message!("view.page_tasks.waited", n = n, count = culprit_model::format::count(f64::from(n))),
        None => message!("view.page_tasks.partly_seen"),
    }
}

pub const fn rules(kind: MssqlFocusedRecipeKind) -> FocusedRules {
    match kind {
        MssqlFocusedRecipeKind::PageWait => FocusedRules {
            dataset: MssqlDataset::PageWaitTargets,
            cost_receipt: true,
            shared_execution: true,
            original_population: false,
            missing_right: None,
        },
        MssqlFocusedRecipeKind::PageWaitTasks => FocusedRules {
            dataset: MssqlDataset::PageWaitTargets,
            cost_receipt: true,
            shared_execution: false,
            original_population: true,
            missing_right: Some(crate::activity::reads::visibility::missing_right),
        },
        MssqlFocusedRecipeKind::PageWaitWriters => FocusedRules {
            dataset: MssqlDataset::PageWaitWriters,
            cost_receipt: true,
            shared_execution: false,
            original_population: false,
            missing_right: None,
        },
        MssqlFocusedRecipeKind::PageTaskHolders => FocusedRules {
            dataset: MssqlDataset::PageTaskHolders,
            cost_receipt: true,
            shared_execution: false,
            original_population: false,
            missing_right: Some(|| message!("view.page_holders.missing_right")),
        },
        MssqlFocusedRecipeKind::RequestMemory => FocusedRules {
            dataset: MssqlDataset::CurrentRequestMemory,
            cost_receipt: true,
            shared_execution: false,
            original_population: false,
            missing_right: None,
        },
        MssqlFocusedRecipeKind::CompilationAdmission => FocusedRules {
            dataset: MssqlDataset::CompilerAdmission,
            cost_receipt: true,
            shared_execution: true,
            original_population: false,
            missing_right: None,
        },
        MssqlFocusedRecipeKind::CacheEntryMemory => FocusedRules {
            dataset: MssqlDataset::CacheEntryMemory,
            cost_receipt: false,
            shared_execution: false,
            original_population: false,
            missing_right: None,
        },
        MssqlFocusedRecipeKind::TableMemory => FocusedRules {
            dataset: MssqlDataset::TableMemory,
            cost_receipt: false,
            shared_execution: false,
            original_population: false,
            missing_right: None,
        },
        MssqlFocusedRecipeKind::ColumnstoreRowgroups => FocusedRules {
            dataset: MssqlDataset::ColumnstoreRowgroups,
            cost_receipt: false,
            shared_execution: false,
            original_population: false,
            missing_right: None,
        },
        MssqlFocusedRecipeKind::FullTextPopulations => FocusedRules {
            dataset: MssqlDataset::FullTextPopulations,
            cost_receipt: false,
            shared_execution: false,
            original_population: false,
            missing_right: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{MssqlFocusedRecipeKind as Kind, missing_right};

    /// A person who may not see something reads which right it takes.
    #[test]
    fn the_tasks_and_the_holders_of_a_page_name_the_right_that_they_need() {
        let right = |kind| missing_right(kind).map(|right| right.render());
        assert!(right(Kind::PageWaitTasks).unwrap().contains("VIEW SERVER STATE"));
        assert!(right(Kind::PageTaskHolders).unwrap().contains("VIEW DATABASE STATE"));
        assert_eq!(right(Kind::RequestMemory), None);
    }
}
