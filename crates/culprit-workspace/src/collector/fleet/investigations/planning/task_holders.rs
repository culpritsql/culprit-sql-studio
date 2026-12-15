//! A paired-original question retains the exact paired originals. A later same-ID Activity row is not a prerequisite.

use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::DiagnosticEvidenceRef;

impl EvidencePlanner<'_> {
    pub(super) async fn paired_original_focus(
        &self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        primary: &DiagnosticEvidenceRef,
        activity_parent: &DiagnosticEvidenceRef,
    ) -> Result<Option<Box<DiagnosticFocus>>> {
        let Some((primary_source, row)) =
            resolve_optional_evidence(outbox, &target.connection, primary, self.recovery, self.cancellation).await?
        else {
            return Ok(None);
        };
        if resolve_optional_evidence(outbox, &target.connection, activity_parent, self.recovery, self.cancellation)
            .await?
            .is_none()
            || self.cancellation.is_cancelled()
        {
            return Ok(None);
        }
        let original =
            outbox.diagnostic_input(&activity_parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await?;
        if original.parent != activity_parent.capture_ref() {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let plan =
            episode.plan_paired_original_focus(&primary_source, &row.record, primary, &original.activity_frame()?)?;
        Ok(writers::ready(plan))
    }
}
