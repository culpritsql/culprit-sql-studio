//! Preserve the typed archive API while the registered read owns interpretation and availability.
use super::super::{EvidenceCapture, Result, invalid, selected_report};
use crate::{
    LocalSnapshotReport, collected_resource_analysis::CollectedResourceAnalysis,
    local_capture_analysis::MssqlSnapshotReport,
};
use culprit_model::GenericSection;
use culprit_model::locate_error;

pub fn suspect_pages_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<Box<GenericSection>>> {
    roster.require(&capture.source().target.engine())?;
    super::super::admit_selected(capture, roster)?;
    suspect_pages(capture)
}

pub fn suspect_pages(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<Box<GenericSection>>> {
    let LocalSnapshotReport::Mssql(MssqlSnapshotReport::SuspectPages(report)) = selected_report(capture)? else {
        return Err(locate_error!(invalid()));
    };
    Ok(capture.with_report(report))
}
