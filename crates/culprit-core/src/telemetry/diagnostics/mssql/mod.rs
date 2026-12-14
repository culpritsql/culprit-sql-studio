//! SQL Server diagnostic state, recovery proof, and report input checks.
use super::{
    ActivityRequestFocus, ActivityRequestSelector, CollectionDescription, DiagnosticEpisode, DiagnosticFocus,
    DiagnosticInvestigationIntent, DiagnosticSignal, NativeReadContext, Result, SourceObservation,
};
use crate::telemetry::{ActivityFrameEvidence, FocusedRecipeKind, MssqlDiagnosticFocus, RecipeSelector};
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{PageInvestigation, PagePrerequisite};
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
        let DiagnosticSignal::Mssql(signal) = &self.signal else { return [None, None] };
        signal
            .primary_questions(self.native_report())
            .map(|question| question.map(|recipe| RecipeSelector::Focused(FocusedRecipeKind::Mssql(recipe))))
    }
}

impl crate::facts::EngineFact {
    pub fn page_prerequisite(&self) -> Option<super::PageSelectionPrerequisite<'_>> {
        use crate::facts::{EngineFact, MssqlFact};
        Some(match self {
            EngineFact::Mssql(MssqlFact::PageWaitTasksSelection { activity, original_context, original_requests }) => {
                PagePrerequisite::Tasks { activity, context: original_context, requests: original_requests }
            }
            EngineFact::Mssql(MssqlFact::PageWaitWritersSelection(focus)) => PagePrerequisite::Writers(focus),
            EngineFact::Mssql(MssqlFact::PageTaskHoldersSelection(focus)) => PagePrerequisite::Holders(focus),
            _ => return None,
        })
    }
}

impl DiagnosticFocus {
    pub fn page_prerequisite(&self) -> Option<super::PageFocusPrerequisite<'_>> {
        let Self::Mssql(focus) = self else { return None };
        Some(match focus {
            MssqlDiagnosticFocus::PageWaitWriters { focus } => PagePrerequisite::Writers(focus),
            MssqlDiagnosticFocus::PageTaskHolders { focus } => PagePrerequisite::Holders(focus),
            MssqlDiagnosticFocus::PageWaitTasks { focus, original_context, original_requests } => {
                PagePrerequisite::Tasks { activity: focus, context: original_context, requests: original_requests }
            }
            _ => return None,
        })
    }
}

impl ActivityFrameEvidence<'_> {
    pub fn supports_page_task_population(&self, source: &CollectionDescription) -> bool {
        self.context().has_qualified_local_owner()
            && self.native().database_writable.is_some()
            && self.native().scope == culprit_model::MeasurementScope::Database
            && source.target.database().is_some()
            && source.target.engine() == culprit_portable_roster::engine_ids::MSSQL
            && source.source == crate::source_id::SESSIONS
    }
}

impl ActivityFrameEvidence<'_> {
    /// The recovered population must match the complete original activity frame and the admitted trigger.
    pub fn verify_page_population_frame(
        &self,
        focus: &ActivityRequestFocus,
        context: &NativeReadContext,
        requests: &[ActivityRequestSelector],
        intent: &DiagnosticInvestigationIntent,
    ) -> Result<()> {
        let source = self.source();
        if !matches!(source.observation, SourceObservation::Activity { header: None, scope: None, .. })
            || self.context() != *context
            || self.page_wait_task_requests()?.as_slice() != requests
            || !self.row(&focus.original.key).is_some_and(|row| {
                row.reference.is_some_and(|reference| intent.focus.matches_parent(source, row.observation, reference))
            })
        {
            return Err(culprit_model::locate_error!(
                DeliveryProblem::Integrity.error(),
                "delivery.diagnostic_mssql.population.original_frame_matches"
            ));
        }
        Ok(())
    }
}
