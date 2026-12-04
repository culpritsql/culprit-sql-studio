use super::super::*;
use crate::collected_resource_analysis::CollectedSuspectPageHistoryAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::MssqlDataset;
use culprit_model::locate_error;
pub fn suspect_pages(capture: &EvidenceCapture) -> Result<CollectedSuspectPageHistoryAnalysis> {
    let input = CapturedState::sources(capture, SnapshotDataset::Mssql(MssqlDataset::SuspectPages))?
        .into_iter()
        .find(|input| input.coverage.source == crate::source_id::SUSPECT_PAGES)
        .ok_or_else(|| locate_error!(invalid()))?;
    let report =
        crate::SuspectPageHistoryReport::from_retained(capture.source(), &input.rows()?, capture.is_read_complete())
            .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedSuspectPageHistoryAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
