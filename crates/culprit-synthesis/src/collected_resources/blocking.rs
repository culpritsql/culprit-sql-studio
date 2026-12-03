//! Reuse original Activity receipts and the same pure graph as current/native explanations.
use super::*;
use culprit_core::{Roster, collected_resource_analysis::CollectedBlockingAnalysis};

pub fn blocking(capture: &EvidenceCapture) -> Result<CollectedBlockingAnalysis> {
    blocking_with(capture, None)
}

pub fn blocking_in(capture: &EvidenceCapture, roster: &Roster) -> Result<CollectedBlockingAnalysis> {
    blocking_with(capture, Some(roster))
}

fn blocking_with(capture: &EvidenceCapture, roster: Option<&Roster>) -> Result<CollectedBlockingAnalysis> {
    if capture.source().observation.activity_blocking_result().is_none() {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let activity = super::activity::CapturedActivity::new(capture)?;
    let rows = activity.rows()?;
    let source = capture.source();
    let complete = capture.is_read_complete();
    let report = match roster {
        Some(roster) => culprit_checks::focused_blocking::explain_in(
            source,
            &rows,
            complete,
            roster.require(&source.target.engine())?,
        )?,
        None => culprit_checks::focused_blocking::explain(source, &rows, complete)?,
    };
    Ok(CollectedBlockingAnalysis { context: crate::collected_context::from_capture(capture), report: Box::new(report) })
}
