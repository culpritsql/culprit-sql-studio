//! The original captured Activity frame is shared with page participation; it does not prove lock acquisition by SQL.
use super::{EvidenceCapture, Result};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use culprit_protocol::maintenance::MaintenanceReport;

pub fn maintenance(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<MaintenanceReport>> {
    let original = capture.activity_original()?;
    let activity = super::activity::recorded(&original)?;
    let owner = roster.require(&capture.source().target.engine())?;
    let report = culprit_core::analysis::maintenance::explain_in(
        capture.source(),
        &activity.rows(),
        capture.is_read_complete(),
        owner,
    )?;
    Ok(capture.with_report(report))
}
