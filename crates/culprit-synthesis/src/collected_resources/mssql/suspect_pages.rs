use super::super::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedSuspectPageHistoryAnalysis;
use culprit_core::locate_error;
use culprit_core::telemetry::MssqlDataset;
pub fn suspect_pages(capture: &EvidenceCapture) -> Result<CollectedSuspectPageHistoryAnalysis> {
    let input = CapturedState::sources(capture, SnapshotDataset::Mssql(MssqlDataset::SuspectPages))?
        .into_iter()
        .find(|input| input.coverage.source == culprit_core::source_id::SUSPECT_PAGES)
        .ok_or_else(|| locate_error!(invalid()))?;
    let read = SuspectPageHistoryRead::from_source(capture.source(), &input.rows()?, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let report = culprit_checks::suspect_pages::explain(&read)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedSuspectPageHistoryAnalysis {
        context: crate::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
