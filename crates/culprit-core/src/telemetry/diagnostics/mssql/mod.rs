//! SQL Server diagnostic state and report input checks.
use crate::telemetry::{FocusedRecipeKind, RecipeSelector};
use culprit_protocol::PageInvestigation;
mod participants;
pub use participants::ReportActivityEvidence;

impl From<PageInvestigation> for RecipeSelector {
    fn from(investigation: PageInvestigation) -> Self {
        let recipe = culprit_mssql::focused_recipe::page_recipe(investigation);
        Self::Focused(FocusedRecipeKind::Mssql(recipe))
    }
}
