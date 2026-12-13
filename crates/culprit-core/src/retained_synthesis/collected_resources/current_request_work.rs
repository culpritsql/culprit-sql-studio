//! Offline request work uses its original native owner and event binding; no live source fills a readback gap.
use super::{CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;
use culprit_protocol::reports::current_request_work_report::CurrentRequestWorkReport;

pub fn current_request_work(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<CurrentRequestWorkReport>> {
    if capture.source().observation.current_request_work_result().is_none() {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let input = CapturedState::new(capture, SnapshotDataset::CurrentRequestWork)?;
    input.database()?;

    let outcome = input.outcome()?;
    let mut report = culprit_core::analysis::current_request_work::explain_recorded(
        capture.source(),
        input.focused_rows()?,
        capture.is_read_complete(),
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    report.source_state = outcome.state;
    report.source_reason = outcome.reason_text().map(str::to_owned);
    Ok(capture.with_report(report))
}
