//! A population question uses its first authenticated frame once per bounded planning pass.

use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::DiagnosticEvidenceRef;

impl EvidencePlanner<'_> {
    pub(super) async fn original_population_focus(
        &mut self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<Option<Box<DiagnosticFocus>>> {
        let capture = reference.capture_ref();
        let key = capture.key()?;
        if !self.population_frames.contains_key(&key) {
            if self.population_frames.len() == MAX_QUESTIONS_PER_PASS {
                return Err(locate_error!(DeliveryProblem::Capacity.error()));
            }
            let Some((source, _)) =
                resolve_optional_evidence(outbox, &target.connection, reference, self.recovery, self.cancellation)
                    .await?
            else {
                return Ok(None);
            };
            let input = outbox.diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await?;
            if input.parent != capture || input.source != source {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
            input.activity_frame()?;
            self.population_frames.insert(key.clone(), input);
        }
        let input =
            self.population_frames.get(&key).ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let frame = input.activity_frame()?;
        Ok(writers::ready(episode.plan_original_population_focus(&frame)?))
    }
}
