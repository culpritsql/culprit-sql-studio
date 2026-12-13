//! Reuse original Activity receipts and the same pure graph as current/native explanations.
use super::{DeliveryProblem, EvidenceCapture, Result};
use crate::collected_resource_analysis::CollectedBlockingAnalysis;
use culprit_model::Roster;

pub fn blocking_in(capture: &EvidenceCapture, roster: &Roster) -> Result<CollectedBlockingAnalysis> {
    blocking_with(capture, roster)
}

fn blocking_with(capture: &EvidenceCapture, roster: &Roster) -> Result<CollectedBlockingAnalysis> {
    if capture.source().observation.activity_blocking_result().is_none() {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let activity = super::activity::CapturedActivity::new(capture)?;
    let rows = activity.rows()?;
    let source = capture.source();
    let complete = capture.is_read_complete();
    let report = culprit_core::analysis::focused_blocking::explain_in_roster(source, &rows, complete, roster)?;
    Ok(CollectedBlockingAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
