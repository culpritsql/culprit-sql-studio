//! A second native question starts from the sealed observation and original actor frame, never a later same-ID actor.

use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::{DiagnosticEvidenceRef, collector_diagnostics::PairedFocusRequirement};

impl EvidencePlanner<'_> {
    pub(super) async fn focus(
        &mut self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        binding: &RouteBinding,
        question: EpisodeQuestion<'_>,
    ) -> Result<Option<Box<DiagnosticFocus>>> {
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
        let Some((source, row)) =
            resolve_optional_evidence(outbox, &target.connection, reference, self.recovery, self.cancellation).await?
        else {
            return Ok(None);
        };
        if recorded {
            return Ok(RecordedExecutionFocus::from_record(&source, &row, reference)
                .map(|focus| Box::new(DiagnosticFocus::RecordedExecution { focus: Box::new(focus) })));
        }
        let TelemetryRecord::Activity(original) = &row.record else {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        };
        Ok(ready(episode.plan_focus(&source, original, reference)?))
    }

    async fn focused_followup(
        &self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<Option<Box<DiagnosticFocus>>> {
        let Some((source, row)) =
            resolve_optional_evidence(outbox, &target.connection, reference, self.recovery, self.cancellation).await?
        else {
            return Ok(None);
        };
        let Some(original) = source.focused_wait_participant() else {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        };
        // Recover the exact original Activity capture through its existing bounded cache owner before borrowing it.
        if resolve_optional_evidence(outbox, &target.connection, &original.parent, self.recovery, self.cancellation)
            .await?
            .is_none()
            || self.cancellation.is_cancelled()
        {
            return Ok(None);
        }
        let parent =
            outbox.diagnostic_input(&original.parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await?;
        if parent.parent != original.parent.capture_ref() {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let frame = parent.activity_frame()?;
        Ok(ready(episode.plan_focused_followup(&source, &row.record, reference, &parent.source, &frame)?))
    }
}

pub(super) fn ready(plan: DiagnosticFocusPlan) -> Option<Box<DiagnosticFocus>> {
    match plan {
        DiagnosticFocusPlan::Ready(focus) => Some(focus),
        DiagnosticFocusPlan::NotRequired | DiagnosticFocusPlan::Unavailable(_) => None,
    }
}
