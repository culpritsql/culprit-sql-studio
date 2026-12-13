//! Offline request work uses its original native owner and event binding; no live source fills a readback gap.
use super::{
    CapturedState, CurrentRequestWorkSnapshot, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, invalid,
};
use crate::collected_resource_analysis::CollectedCurrentRequestWorkAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;

pub fn current_request_work(capture: &EvidenceCapture) -> Result<CollectedCurrentRequestWorkAnalysis> {
    let Some((profile, native, result)) = capture.source().observation.current_request_work_result() else {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    };
    if !result.is_valid_source(capture.source(), native) || !capture.source().partition_is_consistent() {
        return Err(locate_error!(invalid()));
    }
    let input = CapturedState::new(capture, SnapshotDataset::CurrentRequestWork)?;
    input.database()?;
    let observations = input.rows()?.into_iter().cloned().collect::<Vec<_>>();
    let outcome = input.outcome(observations.len())?;
    let snapshot = CurrentRequestWorkSnapshot {
        profile,
        source: input.coverage.source.clone(),
        context: result.read_context(capture.source(), native),
        coverage: input.coverage.clone(),
        result: result.clone(),
        observations,
    };
    let mut report = culprit_core::analysis::current_request_work::explain(&snapshot, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    report.source_state = outcome.state;
    report.source_reason = outcome.reason_text().map(str::to_owned);
    Ok(CollectedCurrentRequestWorkAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
