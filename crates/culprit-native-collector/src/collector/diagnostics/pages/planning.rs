use super::*;
use crate::collector::diagnostics::planning::{declared_issue, reason_after_poll, rebuild_revisions, source_read};
use culprit_core::telemetry::NativeDiagnosticReport;
use culprit_core::telemetry::PageWaitWriterFocus;
use culprit_model::locate_error;
use culprit_model::{error_detail::CollectionStop, plan::digest};
use culprit_protocol::DiagnosticAnalysisStatus;
use culprit_protocol::PageInvestigation;
use culprit_protocol::RecipePurpose;
use std::collections::BTreeSet;

pub(in crate::collector::diagnostics) fn qualify(
    route: RetainedRoute<'_>,
    input: &DiagnosticInput,
    assignment: &DiagnosticAssignment,
    update: &mut DiagnosticUpdate,
) -> Option<Result<BTreeSet<DiagnosisRefusal>>> {
    match route {
        RetainedRoute::QualifyQuestions => Some(source_read::qualify(input, assignment, update)),
        RetainedRoute::AttachContext(_) => {
            Some(qualify_writer_question(input, assignment, assignment.recipes.as_deref()?, update))
        }
        RetainedRoute::PairedActivity(_) => {
            Some(qualify_task_questions(input, assignment, assignment.recipes.as_deref()?, update))
        }
        RetainedRoute::VerifyParents => None,
    }
}

fn qualify_writer_question(
    input: &DiagnosticInput,
    assignment: &DiagnosticAssignment,
    recipes: &[RecipeDescriptor],
    update: &mut DiagnosticUpdate,
) -> Result<BTreeSet<DiagnosisRefusal>> {
    let Some(result) = input.source.focused_page_wait() else {
        return Ok(BTreeSet::new());
    };
    if !input.rows.iter().any(|row| {
        row.row
            .record
            .operational()
            .and_then(|row| row.body.page_wait())
            .is_some_and(|page| PageWaitWriterFocus::eligibility(&input.source, page, &result.focus).is_ok())
    }) {
        return Ok(BTreeSet::new());
    }
    let recipe = recipes.iter().find(|recipe| {
        recipe.purpose == RecipePurpose::Investigation
            && recipe.selector == RecipeSelector::from(PageInvestigation::Writers)
            && recipe.subjects.iter().any(|subject| subject.accepts(&assignment.subject))
    });
    for episode in &mut update.checkpoint.episodes {
        if episode.analysis.needs_work()
            && matches!(&episode.report, Some(DiagnosticReport::Native(NativeDiagnosticReport::PageWait { observation, .. })) if observation.capture_ref() == input.parent)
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
) -> Result<BTreeSet<DiagnosisRefusal>> {
    let recipe = recipes.iter().find(|recipe| {
        recipe.purpose == RecipePurpose::Investigation
            && recipe.selector == RecipeSelector::from(PageInvestigation::Holders)
            && recipe.subjects.iter().any(|subject| subject.accepts(&assignment.subject))
    });
    for episode in &mut update.checkpoint.episodes {
        if episode.analysis.needs_work()
            && episode.latest.capture_ref() == input.parent
            && episode.signal.task_point().is_some()
            && let Some(issue) = reason_after_poll(episode, declared_issue(recipe))
        {
            (episode.analysis, episode.issue) = (DiagnosticAnalysisStatus::Deferred, Some(issue));
        }
    }
    update.step_id = digest(
        &serde_json::to_vec(&("diagnostic-task-recipe-policy-v1", &update.step_id, recipes))
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
    );
    rebuild_revisions(input, update)
}
