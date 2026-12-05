//! The original captured Activity frame is shared with page participation; it does not prove lock acquisition by SQL.
use super::*;
use culprit_core::collected_resource_analysis::CollectedMaintenanceAnalysis;
use culprit_core::evidence::EvidenceCapture;

pub fn maintenance(capture: &EvidenceCapture, roster: &culprit_core::Roster) -> Result<CollectedMaintenanceAnalysis> {
    let activity = super::activity::CapturedActivity::new(capture)?;
    let owner = roster.require(&capture.source().target.engine())?;
    let report = culprit_checks::maintenance::explain_in(
        capture.source(),
        &activity.rows()?,
        capture.is_read_complete(),
        owner,
    )?;
    Ok(CollectedMaintenanceAnalysis { context: crate::collected_context::from_capture(capture), report })
}
