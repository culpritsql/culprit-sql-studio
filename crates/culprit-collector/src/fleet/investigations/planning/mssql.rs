use super::*;
use culprit_core::telemetry::MssqlFocusedRecipeKind;

pub(super) fn primary_questions(
    episode: &DiagnosticEpisode,
) -> [Option<RecipeSelector>; MAX_PRIMARY_STAGES_PER_EPISODE] {
    match &episode.signal {
        DiagnosticSignal::PageTaskWait { .. } => {
            [Some(RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageTaskHolders))), None]
        }
        DiagnosticSignal::RequestMemory { .. } => {
            [Some(RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::RequestMemory))), None]
        }
        DiagnosticSignal::CompilationAdmission { .. } => [
            Some(RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CompilationAdmission))),
            None,
        ],
        DiagnosticSignal::PageWait { .. } if matches!(episode.report, Some(DiagnosticReport::PageWait { .. })) => [
            Some(RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitWriters))),
            Some(RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait))),
        ],
        DiagnosticSignal::PageWait { .. } => {
            [Some(RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait))), None]
        }
        _ => [None, None],
    }
}
