use super::{EvidenceCapture, Result, activity};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use culprit_protocol::reports::session_census_report::SessionCensusReport;

/// The existing Activity owner authenticates the original header, positions and every retained row once.
pub fn session_census(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<Box<SessionCensusReport>>> {
    let original = activity::CapturedActivity::new(capture)?;
    let frame = original.frame()?;
    let report = culprit_core::analysis::session_census::explain_frame(&frame)?;
    Ok(capture.with_report(Box::new(report)))
}
