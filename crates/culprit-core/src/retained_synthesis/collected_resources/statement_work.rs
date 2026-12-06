//! Inspect admitted native statement counter points, without synthesizing query history or a Snapshot.
use super::{CapturedState, EvidenceCapture, Result, Roster, SnapshotDataset, StatementCounterSnapshot};
use crate::collected_resource_analysis::CollectedStatementWorkAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;

pub fn statement_work_in(capture: &EvidenceCapture, roster: &crate::Roster) -> Result<CollectedStatementWorkAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::StatementCounters)?;
    input.database()?;
    let observations = input.rows()?;
    let snapshot = crate::telemetry::StatementCounterSnapshot::from_source(
        capture.source(),
        observations.into_iter().cloned().collect(),
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let engine =
        crate::retained_synthesis::retained_access::RetainedAccess::resolve(roster, capture.source().target.engine())?;
    let report = culprit_core::analysis::statement_work::explain_in(
        &snapshot,
        capture.is_read_complete(),
        crate::EngineAccess::admitted(engine.owner()),
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedStatementWorkAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report,
    })
}
