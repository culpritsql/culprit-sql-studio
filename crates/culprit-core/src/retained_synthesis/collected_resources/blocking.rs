//! Reuse original Activity receipts and the same pure graph as current/native explanations.
use super::{DeliveryProblem, EvidenceCapture, Result};
use crate::BlockingReport;
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use culprit_model::Roster;

pub fn blocking_in(
    capture: &EvidenceCapture,
    roster: &Roster,
) -> Result<CollectedResourceAnalysis<Box<BlockingReport>>> {
    blocking_with(capture, roster)
}

fn blocking_with(capture: &EvidenceCapture, roster: &Roster) -> Result<CollectedResourceAnalysis<Box<BlockingReport>>> {
    if capture.source().activity_blocking_result().is_none() {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let activity = super::activity::CapturedActivity::new(capture)?;
    let rows = activity.rows()?;
    let source = capture.source();
    let complete = capture.is_read_complete();
    let report = culprit_core::analysis::focused_blocking::explain_in_roster(source, &rows, complete, roster)?;
    Ok(capture.with_report(Box::new(report)))
}
