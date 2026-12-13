//! Preserve the typed archive API while the registered read owns interpretation and availability.
use super::super::{EvidenceCapture, Result, invalid, selected_report};
use crate::{
    LocalSnapshotReport, collected_resource_analysis::CollectedSuspectPageHistoryAnalysis,
    local_capture_analysis::MssqlSnapshotReport,
};
use culprit_model::locate_error;

pub fn suspect_pages(capture: &EvidenceCapture) -> Result<CollectedSuspectPageHistoryAnalysis> {
    let LocalSnapshotReport::Mssql(MssqlSnapshotReport::SuspectPages(report)) = selected_report(capture)? else {
        return Err(locate_error!(invalid()));
    };
    Ok(CollectedSuspectPageHistoryAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
