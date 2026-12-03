//! Two authenticated captures keep independent contexts and canonical explanations, without native work.
use super::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedMaintenanceBlockingAnalysis;
use culprit_core::locate_error;

pub fn maintenance_blocking(
    maintenance: &EvidenceCapture,
    blocking: &EvidenceCapture,
) -> Result<CollectedMaintenanceBlockingAnalysis> {
    maintenance_blocking_impl(maintenance, blocking, None)
}

pub fn maintenance_blocking_in(
    maintenance: &EvidenceCapture,
    blocking: &EvidenceCapture,
    roster: &culprit_core::Roster,
) -> Result<CollectedMaintenanceBlockingAnalysis> {
    maintenance_blocking_impl(maintenance, blocking, Some(roster))
}

fn maintenance_blocking_impl(
    maintenance: &EvidenceCapture,
    blocking: &EvidenceCapture,
    roster: Option<&culprit_core::Roster>,
) -> Result<CollectedMaintenanceBlockingAnalysis> {
    let progress = super::maintenance_progress::CapturedMaintenance::new(maintenance)?;
    let focus = progress.snapshot.result.focus.as_deref().ok_or_else(|| locate_error!(invalid()))?;
    if maintenance.capture() == blocking.capture()
        || maintenance.capture() == &focus.parent.capture
        || blocking.capture() == &focus.parent.capture
    {
        return Err(locate_error!(invalid()));
    }
    let activity = super::activity::CapturedActivity::new(blocking)?;
    let frame = activity.frame()?;
    let observation = progress.observation_reference()?;
    if let Some(roster) = roster {
        culprit_core::maintenance_blocking_report::maintenance_blocking_focus(maintenance.source(), blocking.source())
            .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
        admit_selected(maintenance, roster)?;
        admit_selected(blocking, roster)?;
    }
    let mut report = culprit_checks::maintenance_blocking::explain(
        culprit_checks::maintenance_blocking::MaintenanceProgressEvidence {
            source: maintenance.source(),
            snapshot: &progress.snapshot,
            observation: observation.as_ref(),
            read_complete: maintenance.is_read_complete(),
        },
        &frame,
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    progress.qualify_report(&mut report.maintenance);
    Ok(CollectedMaintenanceBlockingAnalysis {
        maintenance_context: crate::collected_context::from_capture(maintenance),
        blocking_context: crate::collected_context::from_capture(blocking),
        report,
    })
}
