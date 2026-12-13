//! The selected authenticated diagnostic stream is read once; referenced application evidence is not reopened.
use super::{EvidenceCapture, EvidenceFamily, Result, invalid};
use crate::collected_resource_analysis::CollectedIncidentHistoryAnalysis;
use crate::retained_synthesis::incident_history::{explain_revisions, retained};
use culprit_evidence::original_projection::admit_records_in;
use culprit_model::locate_error;

pub fn incident_history(capture: &EvidenceCapture) -> Result<CollectedIncidentHistoryAnalysis> {
    incident_history_impl(capture, None)
}

pub fn incident_history_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedIncidentHistoryAnalysis> {
    incident_history_impl(capture, Some(roster))
}

fn incident_history_impl(
    capture: &EvidenceCapture,
    roster: Option<&culprit_model::Roster>,
) -> Result<CollectedIncidentHistoryAnalysis> {
    culprit_evidence::original_projection::references::validate_capture(capture)?;
    if capture.families() != [EvidenceFamily::OperationalSamples] {
        return Err(locate_error!(invalid()));
    }
    let original = capture.verified_original()?;
    let revisions = retained(&original)?;
    if let Some(roster) = roster {
        admit_records_in(capture.source(), capture.records().iter().map(|row| row.row()), roster)?;
    }
    let report = explain_revisions(revisions.entries(), revisions.is_read_complete())?;
    Ok(CollectedIncidentHistoryAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
