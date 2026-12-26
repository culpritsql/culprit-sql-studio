//! The deadlocks of a saved read.
use super::{Result, RetainedAccess, RetainedCoverage, invalid};
use crate::{SnapshotDraft as Snapshot, evidence::NativeProjection, telemetry::TelemetryRecord};
use culprit_evidence::original_projection::{deadlocks::History, finding::OperationalEvidence};
use culprit_model::locate_error;

/// Puts them into the snapshot.
pub(super) fn read(
    original: &NativeProjection<'_>,
    engine: RetainedAccess<'_>,
    snapshot: &mut Snapshot,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let history = original.source().retained_deadlocks(engine.owner())?;
    let events = original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::Deadlock(event) => Ok((row.row_ordinal(), event)),
        _ => Err(locate_error!(invalid())),
    });
    let complete = original.is_read_complete();
    snapshot.deadlocks = history.report(events, complete, measured)?;
    let outcome = History::source_outcome(snapshot.deadlocks.as_ref(), complete)?;
    RetainedCoverage::record(&mut snapshot.sources, outcome);
    Ok(())
}
