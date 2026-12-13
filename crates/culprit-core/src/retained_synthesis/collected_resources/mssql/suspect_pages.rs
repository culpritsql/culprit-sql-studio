//! Preserve the typed archive API while the registered read owns interpretation and availability.
use super::super::{EvidenceCapture, Result, SnapshotDataset, invalid, references};
use crate::{
    LocalCaptureAnalysisKind, LocalSnapshotReport,
    collected_resource_analysis::CollectedSuspectPageHistoryAnalysis,
    local_capture_analysis::{MssqlCaptureAnalysis, MssqlSnapshotReport},
    retained_synthesis::{collected_evidence::native_operations::project_selected_report, remap_integrity},
};
use culprit_model::locate_error;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn suspect_pages(capture: &EvidenceCapture) -> Result<CollectedSuspectPageHistoryAnalysis> {
    let read = references::operational_read(capture, SnapshotDataset::Mssql(MssqlDataset::SuspectPages))?;
    let kind = LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::SuspectPages);
    let Some(LocalSnapshotReport::Mssql(MssqlSnapshotReport::SuspectPages(report))) =
        project_selected_report(&read, kind).map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?
    else {
        return Err(locate_error!(invalid()));
    };
    Ok(CollectedSuspectPageHistoryAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
