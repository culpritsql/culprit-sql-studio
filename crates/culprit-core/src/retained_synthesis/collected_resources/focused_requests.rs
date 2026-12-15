//! A request's header selects the only applicable native explanation.
use super::{DeliveryProblem, EvidenceCapture, Result, SnapshotDataset};
use crate::{MaintenanceProgressReport, analysis, collected_resource_analysis::CollectedResourceAnalysis};
use culprit_protocol::reports::current_request_work_report::CurrentRequestWorkReport;

pub fn current_request_work_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<CurrentRequestWorkReport>> {
    roster.require(&capture.source().target.engine())?;
    super::admit_selected(capture, roster)?;
    current_request_work(capture)
}

pub fn current_request_work(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<CurrentRequestWorkReport>> {
    if capture.source().observation.current_request_work_result().is_none() {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    capture
        .focused_database_report(SnapshotDataset::CurrentRequestWork, analysis::current_request_work::explain_recorded)
}

pub(super) fn require_progress(capture: &EvidenceCapture) -> Result<()> {
    if capture.source().observation.maintenance_progress_result().is_none() {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    Ok(())
}

pub fn maintenance_progress_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<MaintenanceProgressReport>> {
    roster.require(&capture.source().target.engine())?;
    super::admit_selected(capture, roster)?;
    maintenance_progress(capture)
}

pub fn maintenance_progress(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<MaintenanceProgressReport>> {
    require_progress(capture)?;
    capture
        .focused_database_report(SnapshotDataset::MaintenanceProgress, analysis::maintenance_progress::explain_recorded)
}
