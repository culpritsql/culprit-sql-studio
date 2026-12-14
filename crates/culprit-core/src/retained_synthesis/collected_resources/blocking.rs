//! Reuse original Activity receipts and the same pure graph as current/native explanations.
use super::{DeliveryProblem, EvidenceCapture, Result};
use crate::BlockingReport;
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use culprit_model::Roster;

pub fn blocking_in(
    capture: &EvidenceCapture,
    roster: &Roster,
) -> Result<CollectedResourceAnalysis<Box<BlockingReport>>> {
    if capture.source().activity_blocking_result().is_none() {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let original = capture.activity_original()?;
    let activity = super::activity::recorded(&original)?;
    let (report, _) = super::activity::blocking(&activity, roster)?;
    Ok(capture.with_report(Box::new(report)))
}
