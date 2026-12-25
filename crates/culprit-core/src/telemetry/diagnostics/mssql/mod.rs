//! SQL Server diagnostic state, recovery proof, and report input checks.
use super::{
    CollectionDescription, DiagnosticEpisode, DiagnosticFocus, DiagnosticSignal, EngineSignal, Result,
    SourceObservation,
};
use crate::telemetry::{ActivityFrameEvidence, FocusedRecipeKind, MssqlDiagnosticFocus, RecipeSelector};
use culprit_model::{error_detail::DeliveryProblem, i18n::Message};
use culprit_mssql::diagnostic_signal::BEFORE_CURRENT_WORK;
use culprit_protocol::{ActivityCondition, PageInvestigation, PagePrerequisite};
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
    /// What the login needs before the source answers this question.
    pub fn missing_right(&self) -> Option<Message> {
        match self {
            Self::SourceRead { focus } => focus.question.missing_right(),
            Self::Mssql(focus) => culprit_mssql::focused_recipe::missing_right(focus.recipe()),
            Self::RecordedExecution { .. } | Self::Blocking { .. } | Self::CurrentRequestWork { .. } => None,
        }
    }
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
    /// The complete original population and the trigger must belong to this same admitted focus.
    pub fn verify_page_population_frame(&self, frame: &ActivityFrameEvidence<'_>) -> Result<()> {
        let Some(PagePrerequisite::Tasks { activity, context, requests }) = self.page_prerequisite() else {
            return Err(culprit_model::locate_error!(DeliveryProblem::Integrity.error()));
        };
        let source = frame.source();
        if !matches!(source.observation, SourceObservation::Activity { header: None, scope: None, .. })
            || frame.context() != context
            || MssqlDiagnosticFocus::page_wait_task_requests(frame)?.asked_about(&activity.original.key) != *requests
            || !frame.row(&activity.original.key).is_some_and(|row| {
                row.reference.is_some_and(|reference| self.matches_parent(source, row.observation, reference))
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
