//! Original incident evidence can owe independent finite questions, even after its wait is quiet.

use super::*;
use culprit_model::locate_error;
use culprit_model::{error_detail::CollectionStop, plan::digest};
use culprit_protocol::RecipePurpose;
use culprit_protocol::{DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue};

pub(in crate::collector::diagnostics) fn qualify(
    input: &DiagnosticInput,
    assignment: &DiagnosticAssignment,
    update: &mut DiagnosticUpdate,
) -> Result<()> {
    for episode in &mut update.checkpoint.episodes {
        for question in SourceReadQuestion::all() {
            qualify_question(input, assignment, episode, question)?;
        }
    }
    update.step_id = digest(
        &serde_json::to_vec(&("diagnostic-source-read-policy-v2", &update.step_id, &assignment.recipes))
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
    );
    rebuild_revisions(input, update)
}

fn qualify_question(
    input: &DiagnosticInput,
    assignment: &DiagnosticAssignment,
    episode: &mut DiagnosticEpisode,
    question: SourceReadQuestion,
) -> Result<()> {
    if episode.lifecycle == DiagnosticLifecycle::Resolved && question.requires_live_episode() {
        return Ok(());
    }
    let Some(focus) = nominated_focus(input, episode, question)? else { return Ok(()) };
    let existing = episode.source_reads.get_focus(&focus);
    if existing.is_some_and(|stage| !stage.needs_admission()) || !continuation_due(episode, &focus) {
        return Ok(());
    }
    if episode.source_read_context_reuse(&focus).is_some() {
        return Ok(());
    }
    if existing.is_none() && !input_justifies_enrollment(input, episode, &focus) {
        return Ok(());
    }
    let recipe = assignment.recipes.as_deref().and_then(|recipes| {
        recipes.iter().find(|recipe| {
            recipe.purpose == RecipePurpose::Investigation
                && recipe.selector == question.selector()
                && recipe.subjects.iter().any(|subject| subject.accepts(&assignment.subject))
        })
    });
    let issue = if assignment.recipes.is_some() {
        declared_issue(recipe)
    } else {
        DiagnosticAnalysisIssue::SourceUnavailable { code: None, stopped: None }
    };
    *episode = episode
        .enroll_source_read(focus.clone())?
        .transition_source_read(&focus, SourceReadStageState::Deferred { issue })?;
    Ok(())
}

fn nominated_focus(
    input: &DiagnosticInput,
    episode: &DiagnosticEpisode,
    question: SourceReadQuestion,
) -> Result<Option<SourceReadFocus>> {
    if episode.source_reads.latest(question).is_none_or(SourceReadStage::needs_admission)
        && let Some(focus) = episode.source_read_focus(question)?
    {
        return Ok(Some(focus));
    }
    let mut selected = None;
    for row in &input.rows {
        if let Some(focus) =
            SourceReadFocus::from_followup_input(question, episode, &input.source, &row.reference, &row.row)?
        {
            if selected.is_some() {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            selected = Some(focus);
        }
    }
    Ok(selected)
}

fn input_justifies_enrollment(input: &DiagnosticInput, episode: &DiagnosticEpisode, focus: &SourceReadFocus) -> bool {
    if !focus.requires_original_for_enrollment() {
        let parent = focus.prerequisite.observation().unwrap_or(&episode.first);
        return parent.capture_ref() == input.parent;
    }
    if focus.basis.capture_ref() != input.parent {
        return false;
    }
    // The native body, not boundary presence or cost qualification, satisfies the shared attention policy.
    input.rows.iter().any(|row| row.reference == *focus.basis && focus.matches_original(&input.source, &row.row))
}

/// Native observation clocks must witness continued adversity after the SAME scheduler cooldown.
/// This does not reserve work; durable admission independently enforces resource/family cooldown and debt.
pub(crate) fn continuation_due(episode: &DiagnosticEpisode, focus: &SourceReadFocus) -> bool {
    focus.continuation_due(episode, culprit_collector::diagnostics::FOCUSED_COOLDOWN_SECONDS)
}
