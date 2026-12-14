//! Original incident evidence can owe independent finite questions, even after its wait is quiet.

use super::*;
use crate::collector::outbox::DiagnosticInputRow;
use culprit_model::locate_error;
use culprit_model::{error_detail::CollectionStop, plan::digest};
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::RecipePurpose;
use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;
use culprit_protocol::source_read::ReadQuestion;
use std::collections::HashMap;

pub(in crate::collector::diagnostics) fn qualify(
    input: &DiagnosticInput,
    assignment: &DiagnosticAssignment,
    update: &mut DiagnosticUpdate,
) -> Result<()> {
    let rows = InputRows::index(&input.parent, &input.rows)?;
    for episode in &mut update.checkpoint.episodes {
        for question in SourceReadQuestion::all() {
            qualify_question(input, &rows, assignment, episode, question)?;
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
    rows: &InputRows<'_>,
    assignment: &DiagnosticAssignment,
    episode: &mut DiagnosticEpisode,
    question: SourceReadQuestion,
) -> Result<()> {
    if !question.can_start_during(episode.lifecycle) || !question.accepts_engine(&episode.scope.target.engine()) {
        return Ok(());
    }
    let Some(focus) = nominated_focus(input, rows, episode, question)? else { return Ok(()) };
    let existing = episode.source_reads.get_focus(&focus);
    if !episode.source_read_needs_admission(&focus)? || !continuation_due(episode, &focus) {
        return Ok(());
    }
    if existing.is_none() && !input_justifies_enrollment(input, rows, episode, &focus) {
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

/// Outbox inputs can be sparse. Keep the original stream ordinal, never a buffer
/// index. An index hit only locates a row, not authority to use its contents.
struct InputRows<'a> {
    positions: HashMap<(TelemetryStream, u32), &'a DiagnosticInputRow>,
}

impl<'a> InputRows<'a> {
    fn index(parent: &DiagnosticCaptureRef, rows: &'a [DiagnosticInputRow]) -> Result<Self> {
        let mut positions = HashMap::with_capacity(rows.len());
        for row in rows {
            let reference = &row.reference;
            if !reference.belongs_to(parent)
                || positions.insert((reference.stream, reference.row_ordinal), row).is_some()
            {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
        }
        Ok(Self { positions })
    }

    fn original(&self, reference: &DiagnosticEvidenceRef) -> Option<&'a ExportedRecord> {
        let row = *self.positions.get(&(reference.stream, reference.row_ordinal))?;
        (&row.reference == reference).then_some(&row.row)
    }
}

fn nominated_focus(
    input: &DiagnosticInput,
    rows: &InputRows<'_>,
    episode: &DiagnosticEpisode,
    question: SourceReadQuestion,
) -> Result<Option<SourceReadFocus>> {
    if episode.source_reads.latest(question).is_none_or(SourceReadStage::needs_admission)
        && let Some(focus) = episode.source_read_focus(question)?
    {
        return Ok(Some(focus));
    }
    let Some(reference) = episode.followup_reference(question) else { return Ok(None) };
    let Some(row) = rows.original(reference) else { return Ok(None) };
    SourceReadFocus::from_followup_input(question, episode, &input.source, reference, row)
}

fn input_justifies_enrollment(
    input: &DiagnosticInput,
    rows: &InputRows<'_>,
    episode: &DiagnosticEpisode,
    focus: &SourceReadFocus,
) -> bool {
    if !focus.requires_original_for_enrollment() {
        let parent = focus.prerequisite.observation().unwrap_or(&episode.first);
        return parent.belongs_to(&input.parent);
    }
    // The native body, not boundary presence or cost qualification, satisfies the shared attention policy.
    rows.original(&focus.basis).is_some_and(|row| focus.matches_original(&input.source, row))
}

/// Native observation clocks must witness continued adversity after the SAME scheduler cooldown.
/// This does not reserve work; durable admission independently enforces resource/family cooldown and debt.
pub(crate) fn continuation_due(episode: &DiagnosticEpisode, focus: &SourceReadFocus) -> bool {
    focus.continuation_due(episode, culprit_collector::diagnostics::FOCUSED_COOLDOWN_SECONDS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_fixtures::current_execution_profile::{ExecutionProfileCase, current_execution_profile_fixture};

    #[test]
    fn followups_select_the_report_receipt_and_refuse_conflicting_or_foreign_positions() {
        let fixture = current_execution_profile_fixture(ExecutionProfileCase::Observed);
        let reference = &fixture.work_ref;
        let parent = reference.capture_ref();
        assert_eq!(fixture.episode.followup_reference(fixture.focus.question), Some(reference));
        assert_ne!(reference, &fixture.episode.first);
        let selected = DiagnosticInputRow { reference: reference.clone(), row: fixture.work };
        let rows = InputRows::index(&parent, std::slice::from_ref(&selected)).unwrap();
        assert_eq!(rows.original(reference), Some(&selected.row));
        let mut wrong = reference.clone();
        wrong.payload_sha256 = digest(b"another-work-point");
        assert!(rows.original(&wrong).is_none());
        assert!(rows.original(&fixture.episode.first).is_none());
        assert!(InputRows::index(&fixture.capture, std::slice::from_ref(&selected)).is_err());
        let conflicting = DiagnosticInputRow { reference: wrong, row: selected.row.clone() };
        assert!(InputRows::index(&parent, &[selected, conflicting]).is_err());
    }
}
