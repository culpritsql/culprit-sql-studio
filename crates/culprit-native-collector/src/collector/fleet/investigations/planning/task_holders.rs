//! A paired-original question retains the exact paired originals. A later same-ID Activity row is not a prerequisite.

use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;

impl EvidencePlanner<'_> {
    pub(super) async fn paired_original_focus(
        &self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        primary: &DiagnosticEvidenceRef,
        activity_parent: &DiagnosticEvidenceRef,
    ) -> Planned<Box<DiagnosticFocus>> {
        let (primary_source, row) = self.original(outbox, target, primary).await?;
        self.original(outbox, target, activity_parent).await?;
        let original =
            outbox.diagnostic_input(&activity_parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await?;
        if original.parent != activity_parent.capture_ref() {
            return Err(locate_error!(DeliveryProblem::Integrity.error()).into());
        }
        let plan =
            episode.plan_paired_original_focus(&primary_source, &row.record, primary, &original.activity_frame()?)?;
        writers::ready(plan)
    }
}
