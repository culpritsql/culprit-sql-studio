//! Inspect admitted native statement counter points, without synthesizing query history or a Snapshot.
use super::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedStatementWorkAnalysis;
use culprit_core::locate_error;

pub fn statement_work(capture: &EvidenceCapture) -> Result<CollectedStatementWorkAnalysis> {
    statement_work_with(capture, None)
}

pub fn statement_work_in(
    capture: &EvidenceCapture,
    roster: &culprit_core::Roster,
) -> Result<CollectedStatementWorkAnalysis> {
    statement_work_with(capture, Some(roster))
}

fn statement_work_with(
    capture: &EvidenceCapture,
    roster: Option<&culprit_core::Roster>,
) -> Result<CollectedStatementWorkAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::StatementCounters)?;
    input.database()?;
    let observations = input.rows()?;
    let snapshot = culprit_core::telemetry::StatementCounterSnapshot::from_source(
        capture.source(),
        observations.into_iter().cloned().collect(),
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let engine = crate::retained_access::RetainedAccess::resolve(roster, capture.source().target.engine())?;
    let report = culprit_checks::statement_work::explain_in(
        &snapshot,
        capture.is_read_complete(),
        culprit_core::EngineAccess::admitted(engine.admitted_owner()?),
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedStatementWorkAnalysis { context: crate::collected_context::from_capture(capture), report })
}
