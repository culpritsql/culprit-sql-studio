//! A second native question starts from the sealed observation and original actor frame, never a later same-ID actor.

use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::collector_diagnostics::PairedFocusRequirement;

impl EvidencePlanner<'_> {
    pub(super) async fn focus(
        &mut self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        binding: &RouteBinding,
        question: EpisodeQuestion<'_>,
    ) -> Planned<Box<DiagnosticFocus>> {
        if let EpisodeQuestion::Followup(stage) = question {
            return self.source_read(outbox, target, episode, binding, stage).await;
        }
        let selector = question.selector();
        if let Some(requirement) = episode.paired_focus_requirement(&selector) {
            return match requirement {
                PairedFocusRequirement::PairedOriginal { primary, activity_parent } => {
                    self.paired_original_focus(outbox, target, episode, primary, activity_parent).await
                }
                PairedFocusRequirement::FocusedFollowup { observation } => {
                    self.focused_followup(outbox, target, episode, observation).await
                }
                PairedFocusRequirement::OriginalPopulation { activity_evidence } => {
                    self.original_population_focus(outbox, target, episode, activity_evidence).await
                }
            };
        }
        let recorded = episode.signal.recorded_execution_selector() == Some(selector);
        let reference = if recorded { &episode.first } else { &episode.latest };
        let (source, row) = self.original(outbox, target, reference).await?;
        if recorded {
            // The log names no execution that this server could be asked about.
            let focus = RecordedExecutionFocus::from_record(&source, &row, reference)
                .ok_or(Unasked::Never(DiagnosticAnalysisIssue::EvidenceUnavailable))?;
            return Ok(Box::new(DiagnosticFocus::RecordedExecution { focus: Box::new(focus) }));
        }
        let TelemetryRecord::Activity(original) = &row.record else {
            return Err(locate_error!(DeliveryProblem::Integrity.error()).into());
        };
        ready(episode.plan_focus(&source, original, reference)?)
    }

    async fn focused_followup(
        &self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        reference: &DiagnosticEvidenceRef,
    ) -> Planned<Box<DiagnosticFocus>> {
        let (source, row) = self.original(outbox, target, reference).await?;
        let Some(original) = source.focused_wait_participant() else {
            return Err(locate_error!(DeliveryProblem::Integrity.error()).into());
        };
        // Recover the exact original Activity capture through its existing bounded cache owner before borrowing it.
        self.original(outbox, target, &original.parent).await?;
        let parent =
            outbox.diagnostic_input(&original.parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await?;
        if parent.parent != original.parent.capture_ref() {
            return Err(locate_error!(DeliveryProblem::Integrity.error()).into());
        }
        let frame = parent.activity_frame()?;
        ready(episode.plan_focused_followup(&source, &row.record, reference, &parent.source, &frame)?)
    }
}

pub(super) fn ready(plan: DiagnosticFocusPlan) -> Planned<Box<DiagnosticFocus>> {
    match plan {
        DiagnosticFocusPlan::Ready(focus) => Ok(focus),
        DiagnosticFocusPlan::NotRequired => Err(Unasked::NotNow),
        DiagnosticFocusPlan::Unavailable(issue) => Err(Unasked::Never(issue)),
    }
}
