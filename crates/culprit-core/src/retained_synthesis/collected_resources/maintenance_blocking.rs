//! Two authenticated captures keep independent contexts and canonical explanations, without native work.
use super::{EvidenceCapture, Result, Roster, activity, admit_selected, invalid, maintenance_progress};
use crate::collected_resource_analysis::CollectedMaintenanceBlockingAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;

pub fn maintenance_blocking_in(
    maintenance: &EvidenceCapture,
    blocking: &EvidenceCapture,
    roster: &crate::Roster,
) -> Result<CollectedMaintenanceBlockingAnalysis> {
    maintenance_blocking_impl(maintenance, blocking, roster)
}

fn maintenance_blocking_impl(
    maintenance: &EvidenceCapture,
    blocking: &EvidenceCapture,
    roster: &crate::Roster,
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
    crate::maintenance_blocking_report::maintenance_blocking_focus(maintenance.source(), blocking.source())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    admit_selected(maintenance, roster)?;
    admit_selected(blocking, roster)?;
    let mut report = culprit_core::analysis::maintenance_blocking::explain(
        culprit_core::analysis::maintenance_blocking::MaintenanceProgressEvidence {
            source: maintenance.source(),
            snapshot: &progress.snapshot,
            observation: observation.as_ref(),
            read_complete: maintenance.is_read_complete(),
        },
        &frame,
        roster,
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    progress.qualify_report(&mut report.maintenance);
    Ok(CollectedMaintenanceBlockingAnalysis {
        maintenance_context: crate::retained_synthesis::collected_context::from_capture(maintenance),
        blocking_context: crate::retained_synthesis::collected_context::from_capture(blocking),
        report,
    })
}
