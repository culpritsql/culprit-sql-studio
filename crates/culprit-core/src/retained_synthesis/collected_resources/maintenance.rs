//! The original captured Activity frame is shared with page participation; it does not prove lock acquisition by SQL.
use super::{EvidenceCapture, Result, Roster, activity};
use crate::collected_resource_analysis::CollectedMaintenanceAnalysis;

pub fn maintenance(capture: &EvidenceCapture, roster: &crate::Roster) -> Result<CollectedMaintenanceAnalysis> {
    let activity = super::activity::CapturedActivity::new(capture)?;
    let owner = roster.require(&capture.source().target.engine())?;
    let report = culprit_core::analysis::maintenance::explain_in(
        capture.source(),
        &activity.rows()?,
        capture.is_read_complete(),
        owner,
    )?;
    Ok(CollectedMaintenanceAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report,
    })
}
