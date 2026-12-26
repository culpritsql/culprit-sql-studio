//! Original incident evidence can owe independent finite questions, even after its wait is quiet.

use super::*;
use crate::collector::outbox::DiagnosticInputRow;
use culprit_model::locate_error;
use culprit_model::{error_detail::CollectionStop, plan::digest};
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::RecipePurpose;
use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;
use culprit_protocol::source_read::ReadQuestion;
use std::collections::{BTreeSet, HashMap};

pub(in crate::collector::diagnostics) fn qualify(
    input: &DiagnosticInput,
    assignment: &DiagnosticAssignment,
    update: &mut DiagnosticUpdate,
) -> Result<BTreeSet<DiagnosisRefusal>> {
    let rows = InputRows::index(&input.parent, &input.rows)?;
    let failed = ask_each(&mut update.checkpoint.episodes, |episode, question| {
        with_question(input, &rows, assignment, episode, question)
    });
    share_answers(&mut update.checkpoint.episodes)?;
    update.step_id = digest(
        &serde_json::to_vec(&("diagnostic-source-read-policy-v2", &update.step_id, &assignment.recipes))
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
    );
    let mut refused = rebuild_revisions(input, update)?;
    let refusal = |(question, error): &(SourceReadQuestion, Error)| DiagnosisRefusal::Question {
        question: match (recipe_of(assignment, *question), question.policy().source.selector()) {
            (Some(recipe), _) => recipe.id.clone(),
            (None, source) => source.unwrap_or("unknown").into(),
        },
        rule: DiagnosisRefusal::rule_of(error),
    };
    refused.extend(failed.iter().map(refusal));
    Ok(refused)
}

/// Every question about every incident, and those that failed. A question can only add itself to an incident, so
/// whatever is wrong with it costs neither the answers that are there nor the questions behind it.
fn ask_each(
    episodes: &mut [DiagnosticEpisode],
    with: impl Fn(&DiagnosticEpisode, SourceReadQuestion) -> Result<Option<DiagnosticEpisode>>,
) -> Vec<(SourceReadQuestion, Error)> {
    let mut failed = Vec::new();
    for episode in episodes {
        for question in SourceReadQuestion::all() {
            match with(episode, question) {
                Ok(Some(asked)) => *episode = asked,
                Ok(None) => (),
                Err(error) => failed.push((question, error)),
            }
        }
    }
    failed
}

/// A question that another incident has asked about the same work already has its answer.
fn share_answers(episodes: &mut [DiagnosticEpisode]) -> Result<()> {
    for index in 0..episodes.len() {
        if !episodes[index].source_reads.iter().any(SourceReadStage::needs_admission) {
            continue;
        }
        for other in 0..episodes.len() {
            if let Some(next) = episodes[index].answered_by(&episodes[other])? {
                episodes[index] = next;
            }
        }
    }
    Ok(())
}

fn recipe_of(assignment: &DiagnosticAssignment, question: SourceReadQuestion) -> Option<&RecipeDescriptor> {
    assignment.recipes.as_deref()?.iter().find(|recipe| {
        recipe.purpose == RecipePurpose::Investigation
            && recipe.selector == question.selector()
            && recipe.subjects.iter().any(|subject| subject.accepts(&assignment.subject))
    })
}

/// The incident with this question. None if it doesn't fit, or if it's already there.
fn with_question(
    input: &DiagnosticInput,
    rows: &InputRows<'_>,
    assignment: &DiagnosticAssignment,
    episode: &DiagnosticEpisode,
    question: SourceReadQuestion,
) -> Result<Option<DiagnosticEpisode>> {
    if !question.can_start_during(episode.lifecycle) || !question.accepts_engine(&episode.scope.target.engine()) {
        return Ok(None);
    }
    let Some(focus) = nominated_focus(input, rows, episode, question)? else { return Ok(None) };
    let existing = episode.source_reads.get_focus(&focus);
    if !episode.source_read_needs_admission(&focus)? || !continuation_due(episode, &focus) {
        return Ok(None);
    }
    if existing.is_none() && !input_justifies_enrollment(input, rows, episode, &focus) {
        return Ok(None);
    }
    let found = if assignment.recipes.is_some() {
        declared_issue(recipe_of(assignment, question))
    } else {
        DiagnosticAnalysisIssue::SourceUnavailable { code: None, stopped: None }
    };
    let known = existing.and_then(|stage| stage.state.issue());
    let issue = DiagnosticAnalysisIssue::after_poll(known, found);
    if known == Some(&issue) {
        return Ok(None);
    }
    let asked = episode.enroll_source_read(focus.clone())?;
    asked.transition_source_read(&focus, SourceReadStageState::Deferred { issue }).map(Some)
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

    /// Each question reads a different part of the answer, so one of them can meet something that it doesn't expect.
    #[test]
    fn a_question_that_fails_costs_neither_the_answer_nor_the_questions_behind_it() {
        let fixture = current_execution_profile_fixture(ExecutionProfileCase::Observed);
        let fits = fixture.focus.question;
        let others = SourceReadQuestion::all().filter(|question| *question != fits).take(2).collect::<Vec<_>>();
        let mut episodes = [fixture.episode.clone(), fixture.episode.clone()];
        let failed = ask_each(&mut episodes, |episode, question| match question {
            _ if others.contains(&question) => {
                Err(locate_error!(CollectionStop::InvalidPage.error(), "fixture.question"))
            }
            _ if question == fits => episode.enroll_source_read(fixture.focus.clone()).map(Some),
            _ => Ok(None),
        });
        for episode in &episodes {
            assert!(episode.report.is_some() && episode.report == fixture.episode.report);
            assert_eq!(episode.source_reads.iter().map(|stage| stage.focus.question).collect::<Vec<_>>(), [fits]);
        }
        // Each of them, for each incident.
        let expected = others.iter().chain(&others).map(|question| (*question, Some("fixture.question".to_owned())));
        let failed =
            failed.iter().map(|(question, error)| (*question, DiagnosisRefusal::rule_of(error))).collect::<Vec<_>>();
        assert_eq!(failed, expected.collect::<Vec<_>>());
        assert!(ask_each(&mut episodes, |_, _| Ok(None)).is_empty());
    }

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
        wrong.payload_sha256 = digest(b"another-work-point").into();
        assert!(rows.original(&wrong).is_none());
        assert!(rows.original(&fixture.episode.first).is_none());
        assert!(InputRows::index(&fixture.capture, std::slice::from_ref(&selected)).is_err());
        let conflicting = DiagnosticInputRow { reference: wrong, row: selected.row.clone() };
        assert!(InputRows::index(&parent, &[selected, conflicting]).is_err());
    }
}
