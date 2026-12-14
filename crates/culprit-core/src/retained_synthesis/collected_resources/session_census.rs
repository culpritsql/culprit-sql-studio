use super::{EvidenceCapture, Result};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use culprit_protocol::reports::session_census_report::SessionCensusReport;

/// The existing Activity owner authenticates the original header, positions and every retained row once.
pub fn session_census(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<Box<SessionCensusReport>>> {
    let original = capture.activity_original()?;
    let activity = super::activity::recorded(&original)?;
    let frame = super::activity::frame(&activity)?;
    let report = culprit_core::analysis::session_census::explain_frame(&frame)?;
    Ok(capture.with_report(Box::new(report)))
}
