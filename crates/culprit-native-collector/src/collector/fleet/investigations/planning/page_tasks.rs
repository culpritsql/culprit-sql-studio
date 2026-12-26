//! A population question uses its first authenticated frame once per bounded planning pass.

use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;

impl EvidencePlanner<'_> {
    pub(super) async fn original_population_focus(
        &mut self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        reference: &DiagnosticEvidenceRef,
    ) -> Planned<Box<DiagnosticFocus>> {
        let capture = reference.capture_ref();
        let key = capture.proof().map_err(Rejected::Rule)?;
        if !self.population_frames.contains_key(&key) {
            if self.population_frames.len() == MAX_QUESTIONS_PER_PASS {
                return Err(locate_error!(DeliveryProblem::Capacity.error()).into());
            }
            let (source, _) = self.original(outbox, target, reference).await?;
            let input = self.poll(outbox, reference).await?;
            if input.source != source {
                return Err(rule_broken!(DeliveryProblem::Integrity.error()).into());
            }
            input.activity_frame().map_err(Rejected::Rule)?;
            self.population_frames.insert(key.clone(), input);
        }
        let input = self.population_frames.get(&key).ok_or_else(|| rule_broken!(DeliveryProblem::Integrity.error()))?;
        let frame = input.activity_frame().map_err(Rejected::Rule)?;
        writers::ready(episode.plan_original_population_focus(&frame).map_err(Rejected::Rule)?)
    }
}
