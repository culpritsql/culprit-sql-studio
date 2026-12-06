use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset, retained_suspect_pages};
use crate::collected_resource_analysis::CollectedSuspectPageHistoryAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::MssqlDataset;
use culprit_model::locate_error;
pub fn suspect_pages(capture: &EvidenceCapture) -> Result<CollectedSuspectPageHistoryAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::SuspectPages))?;
    let read = crate::telemetry::retained_suspect_pages(capture.source(), &input.rows()?, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let report = crate::reports::suspect_pages::from_retained(&read)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedSuspectPageHistoryAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
