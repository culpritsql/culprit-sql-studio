//! SQL Server diagnostic state, recovery proof, and report input checks.
use super::{
    ActivityRequestFocus, ActivityRequestSelector, CollectionDescription, DiagnosticEpisode, DiagnosticFocus,
    DiagnosticInvestigationIntent, DiagnosticReport, DiagnosticSignal, NativeReadContext, Result, SourceObservation,
};
use crate::telemetry::MssqlDiagnosticSignal;
use crate::telemetry::NativeDiagnosticReport;
use crate::telemetry::{ActivityFrameEvidence, FocusedRecipeKind, MssqlDiagnosticFocus, RecipeSelector};
use culprit_model::error_detail::DeliveryProblem;
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_protocol::{PageInvestigation, PagePrerequisite};
mod participants;
pub use participants::ReportActivityEvidence;

impl From<PageInvestigation> for RecipeSelector {
    fn from(investigation: PageInvestigation) -> Self {
        let recipe = match investigation {
            PageInvestigation::Wait => MssqlFocusedRecipeKind::PageWait,
            PageInvestigation::Tasks => MssqlFocusedRecipeKind::PageWaitTasks,
            PageInvestigation::Writers => MssqlFocusedRecipeKind::PageWaitWriters,
            PageInvestigation::Holders => MssqlFocusedRecipeKind::PageTaskHolders,
        };
        Self::Focused(FocusedRecipeKind::Mssql(recipe))
    }
}

impl DiagnosticEpisode {
    pub fn native_primary_questions(&self) -> [Option<RecipeSelector>; 2] {
        match &self.signal {
            DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { .. }) => {
                [Some(PageInvestigation::Holders.into()), None]
            }
            DiagnosticSignal::Mssql(MssqlDiagnosticSignal::RequestMemory { .. }) => {
                [Some(RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::RequestMemory))), None]
            }
            DiagnosticSignal::Mssql(MssqlDiagnosticSignal::CompilationAdmission { .. }) => [
                Some(RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CompilationAdmission))),
                None,
            ],
            DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageWait { .. })
                if matches!(self.report, Some(DiagnosticReport::Native(NativeDiagnosticReport::PageWait { .. }))) =>
            {
                [Some(PageInvestigation::Writers.into()), Some(PageInvestigation::Wait.into())]
            }
            DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageWait { .. }) => {
                [Some(PageInvestigation::Wait.into()), None]
            }
            _ => [None, None],
        }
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
