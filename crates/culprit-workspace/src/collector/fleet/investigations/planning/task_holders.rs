//! The task question retains the exact paired originals. A later same-ID Activity row is not a prerequisite.

use super::*;
use culprit_core::telemetry::MssqlDiagnosticSignal;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;

impl EvidencePlanner<'_> {
    pub(super) async fn task_holders(
        &self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
    ) -> Result<Option<Box<DiagnosticFocus>>> {
        let DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { parent, page, .. }) = &episode.signal else {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        };
        let Some((page_source, row)) =
            resolve_optional_evidence(outbox, &target.connection, page, self.recovery, self.cancellation).await?
        else {
            return Ok(None);
        };
        let Some(point) = row.record.operational().and_then(|row| row.body.page_wait()) else {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        };
        if resolve_optional_evidence(outbox, &target.connection, parent, self.recovery, self.cancellation)
            .await?
            .is_none()
            || self.cancellation.is_cancelled()
        {
            return Ok(None);
        }
        let original = outbox.diagnostic_input(&parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await?;
        if original.parent != parent.capture_ref() {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let plan = plan_page_task_holder_focus(&page_source, point, page, &original.activity_frame()?)?;
        let Some(focus) = writers::ready(plan) else { return Ok(None) };
        if !episode.matches_focus(&focus) {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        Ok(Some(focus))
    }
}
