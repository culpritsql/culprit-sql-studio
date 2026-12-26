//! The selected authenticated diagnostic stream is read once; referenced application evidence is not reopened.
use super::{EvidenceCapture, EvidenceFamily, Result, invalid};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::incident_history::{explain_revisions, retained, say_what_is_missing};
use culprit_evidence::original_projection::admit_records_in;
use culprit_model::locate_error;
use culprit_protocol::reports::incident_history_report::IncidentHistoryReport;

pub fn incident_history(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<Box<IncidentHistoryReport>>> {
    incident_history_impl(capture, None)
}

pub fn incident_history_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<Box<IncidentHistoryReport>>> {
    incident_history_impl(capture, Some(roster))
}

fn incident_history_impl(
    capture: &EvidenceCapture,
    roster: Option<&culprit_model::Roster>,
) -> Result<CollectedResourceAnalysis<Box<IncidentHistoryReport>>> {
    culprit_evidence::original_projection::references::validate_capture(capture)?;
    if capture.families() != [EvidenceFamily::OperationalSamples] {
        return Err(locate_error!(invalid()));
    }
    let original = capture.verified_original()?;
    let revisions = retained(&original)?;
    if let Some(roster) = roster {
        admit_records_in(capture.source(), capture.records().iter().map(|row| row.row()), roster)?;
    }
    let mut report = explain_revisions(revisions.entries(), revisions.is_read_complete())?;
    say_what_is_missing(capture.source(), &mut report)?;
    Ok(capture.with_report(Box::new(report)))
}
