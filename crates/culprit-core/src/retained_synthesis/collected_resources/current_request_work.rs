//! Offline request work uses its original native owner and event binding; no live source fills a readback gap.
use super::{CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedCurrentRequestWorkAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;

pub fn current_request_work(capture: &EvidenceCapture) -> Result<CollectedCurrentRequestWorkAnalysis> {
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
    Ok(CollectedCurrentRequestWorkAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
