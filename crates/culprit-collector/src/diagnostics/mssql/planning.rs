use super::*;
use crate::diagnostics::planning::{declared_issue, rebuild_revisions, source_read};
use culprit_core::telemetry::MssqlFocusedRecipeKind;
use culprit_model::locate_error;

pub(in crate::diagnostics) fn qualify(
    fact: &culprit_core::facts::MssqlFact,
    input: &DiagnosticInput,
    assignment: &DiagnosticAssignment,
    update: &mut DiagnosticUpdate,
) -> Option<Result<()>> {
    use culprit_core::facts::MssqlFact;
    match fact {
        MssqlFact::FocusedCompilationAdmissionScope { .. } => Some(source_read::qualify(input, assignment, update)),
        MssqlFact::FocusedPageWaitScope { .. } => {
            Some(qualify_writer_question(input, assignment, assignment.recipes.as_deref()?, update))
        }
        MssqlFact::PageWaitTargetsScope { original_activity: Some(_), .. } => {
            Some(qualify_task_questions(input, assignment, assignment.recipes.as_deref()?, update))
        }
        _ => None,
    }
}

fn qualify_writer_question(
    input: &DiagnosticInput,
    assignment: &DiagnosticAssignment,
    recipes: &[RecipeDescriptor],
    update: &mut DiagnosticUpdate,
) -> Result<()> {
    let Some(result) = input.source.observation.focused_page_wait() else {
        return Ok(());
    };
    if !input.rows.iter().any(|row| {
        row.row
            .record
            .operational()
            .and_then(|row| row.body.page_wait())
            .is_some_and(|page| supports_page_wait_writers(&input.source, page, &result.focus))
    }) {
        return Ok(());
    }
    let recipe = recipes.iter().find(|recipe| {
        recipe.purpose == RecipePurpose::Investigation
            && recipe.selector
                == RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitWriters))
            && recipe.subjects.iter().any(|subject| subject.accepts(&assignment.subject))
    });
    for episode in &mut update.checkpoint.episodes {
        if episode.analysis.needs_work()
            && matches!(&episode.report, Some(DiagnosticReport::PageWait { observation, .. }) if observation.capture_ref() == input.parent)
        {
            episode.analysis = DiagnosticAnalysisStatus::Deferred;
            episode.issue = Some(declared_issue(recipe));
        }
    }
    update.step_id = digest(
        &serde_json::to_vec(&("diagnostic-writer-recipe-policy-v1", &update.step_id, recipes))
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
    );
    rebuild_revisions(input, update)
}

fn qualify_task_questions(
    input: &DiagnosticInput,
    assignment: &DiagnosticAssignment,
    recipes: &[RecipeDescriptor],
    update: &mut DiagnosticUpdate,
) -> Result<()> {
    let recipe = recipes.iter().find(|recipe| {
        recipe.purpose == RecipePurpose::Investigation
            && recipe.selector
                == RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageTaskHolders))
            && recipe.subjects.iter().any(|subject| subject.accepts(&assignment.subject))
    });
    for episode in &mut update.checkpoint.episodes {
        if episode.analysis.needs_work()
            && episode.latest.capture_ref() == input.parent
            && matches!(episode.signal, DiagnosticSignal::PageTaskWait { .. })
        {
            episode.analysis = DiagnosticAnalysisStatus::Deferred;
            episode.issue = Some(declared_issue(recipe));
        }
    }
    update.step_id = digest(
        &serde_json::to_vec(&("diagnostic-task-recipe-policy-v1", &update.step_id, recipes))
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
    );
    rebuild_revisions(input, update)
}
