//! SQL Server diagnostic state and report input checks.
use super::{DiagnosticEpisode, DiagnosticSignal, EngineSignal};
use crate::telemetry::{FocusedRecipeKind, RecipeSelector};
use culprit_mssql::diagnostic_signal::BEFORE_CURRENT_WORK;
use culprit_protocol::{ActivityCondition, PageInvestigation};
mod participants;
pub use participants::ReportActivityEvidence;

impl From<PageInvestigation> for RecipeSelector {
    fn from(investigation: PageInvestigation) -> Self {
        let recipe = culprit_mssql::focused_recipe::page_recipe(investigation);
        Self::Focused(FocusedRecipeKind::Mssql(recipe))
    }
}

impl DiagnosticEpisode {
    pub fn native_primary_questions(&self) -> [Option<RecipeSelector>; 2] {
        if matches!(self.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. }) {
            let first = (self.scope.target.engine() == culprit_mssql::ID).then_some(BEFORE_CURRENT_WORK);
            let kinds = [first.map(FocusedRecipeKind::Mssql), Some(FocusedRecipeKind::CurrentRequestWork)];
            return kinds.map(|kind| kind.map(RecipeSelector::Focused));
        }
        let DiagnosticSignal::Engine(EngineSignal::Mssql(signal)) = &self.signal else { return [None, None] };
        signal
            .primary_questions(self.native_report())
            .map(|question| question.map(|recipe| RecipeSelector::Focused(FocusedRecipeKind::Mssql(recipe))))
    }
}
