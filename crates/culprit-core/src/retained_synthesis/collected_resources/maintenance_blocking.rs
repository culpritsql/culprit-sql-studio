//! Two authenticated captures keep independent contexts and canonical explanations, without native work.
use super::{EvidenceCapture, Result, admit_selected, invalid};
use crate::collected_resource_analysis::CollectedMaintenanceBlockingAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;

pub fn maintenance_blocking_in(
    maintenance: &EvidenceCapture,
    blocking: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedMaintenanceBlockingAnalysis> {
    super::focused_requests::require_progress(maintenance)?;
    let observations = maintenance.focused_database_rows(super::SnapshotDataset::MaintenanceProgress)?;
    let focus = crate::maintenance_blocking_report::maintenance_blocking_focus(maintenance.source(), blocking.source())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    if maintenance.capture() == blocking.capture()
        || maintenance.capture() == &focus.parent.capture
        || blocking.capture() == &focus.parent.capture
    {
        return Err(locate_error!(invalid()));
    }
    let original = blocking.activity_original()?;
    let activity = super::activity::recorded(&original)?;
    let frame = activity.frame()?;
    let observation = maintenance.focused_reference()?;
    admit_selected(maintenance, roster)?;
    admit_selected(blocking, roster)?;
    let report = culprit_core::analysis::maintenance_blocking::explain(
        culprit_core::analysis::maintenance_blocking::MaintenanceProgressEvidence {
            source: maintenance.source(),
            observations,
            observation: observation.as_ref(),
            read_complete: maintenance.is_read_complete(),
        },
        &frame,
        roster,
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedMaintenanceBlockingAnalysis {
        maintenance_context: culprit_evidence::original_projection::context::from_capture(maintenance),
        blocking_context: culprit_evidence::original_projection::context::from_capture(blocking),
        report,
    })
}
