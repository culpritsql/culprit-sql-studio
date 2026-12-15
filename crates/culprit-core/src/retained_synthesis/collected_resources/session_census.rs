use super::{EvidenceCapture, Result};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use culprit_model::Roster;
use culprit_protocol::reports::session_census_report::SessionCensusReport;

/// The existing Activity owner authenticates the original header, positions and every retained row once.
pub fn session_census(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<Box<SessionCensusReport>>> {
    session_census_impl(capture, None)
}

pub fn session_census_in(
    capture: &EvidenceCapture,
    roster: &Roster,
) -> Result<CollectedResourceAnalysis<Box<SessionCensusReport>>> {
    session_census_impl(capture, Some(roster))
}

fn session_census_impl(
    capture: &EvidenceCapture,
    roster: Option<&Roster>,
) -> Result<CollectedResourceAnalysis<Box<SessionCensusReport>>> {
    let original = capture.activity_original()?;
    let activity = super::activity::recorded(&original)?;
    let frame = activity.frame()?;
    if let Some(roster) = roster {
        roster.require(&capture.source().target.engine())?;
        culprit_evidence::original_projection::admit_captures_in(std::iter::once(capture), roster)?;
    }
    let report = culprit_core::analysis::session_census::explain_frame(&frame)?;
    Ok(capture.with_report(Box::new(report)))
}
