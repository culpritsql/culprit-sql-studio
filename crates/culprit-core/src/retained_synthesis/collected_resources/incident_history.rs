//! The selected authenticated diagnostic stream is read once; referenced application evidence is not reopened.
use super::{EvidenceCapture, EvidenceFamily, Result, invalid};
use crate::collected_resource_analysis::CollectedIncidentHistoryAnalysis;
use culprit_model::locate_error;
use culprit_protocol::DiagnosticCaptureRef;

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
    let original = DiagnosticCaptureRef {
        capture: capture.capture().clone(),
        manifest_sha256: capture.capture_manifest_sha256().into(),
        source_scope_id: capture.source().captured_range()?.scope_id,
    };
    let rows = capture
        .records()
        .iter()
        .map(|row| {
            let reference = culprit_evidence::original_projection::references::from_record(capture, row)?;
            Ok((row.row(), reference.row_ordinal))
        })
        .collect::<Result<Vec<_>>>()?;
    let report = crate::retained_synthesis::incident_history::from_original_impl(
        capture.source(),
        &original,
        &rows,
        capture.is_read_complete(),
        roster,
    )?;
    Ok(CollectedIncidentHistoryAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
