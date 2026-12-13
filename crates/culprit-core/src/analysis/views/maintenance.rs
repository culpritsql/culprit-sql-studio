//! Match each original activity observation to its owner before projecting maintenance inputs.
use crate::telemetry::{ActivityFrameEvidence, ActivityFrameRow, CollectionDescription};
use culprit_checks::views::maintenance;
use culprit_model::{ResolvedEngine, Result, engine_access::EngineAccess};
use culprit_protocol::maintenance::MaintenanceReport;

pub fn explain_in(
    source: &CollectionDescription,
    rows: &[ActivityFrameRow<'_>],
    read_complete: bool,
    owner: ResolvedEngine,
) -> Result<MaintenanceReport> {
    let frame = ActivityFrameEvidence::new(source, rows, read_complete)?;
    EngineAccess::admitted(owner).require_owner(source.target.engine())?;
    explain_frame(&frame, rows)
}

/// Keep source presentation order when reusing the qualified participant index of a blocking report.
pub(super) fn explain_frame<'a>(
    frame: &ActivityFrameEvidence<'a>,
    rows: &[ActivityFrameRow<'a>],
) -> Result<MaintenanceReport> {
    maintenance::explain(super::activity_read(frame), rows.iter().map(|row| row.observation))
}

#[cfg(test)]
pub(super) mod tests;

#[cfg(test)]
mod classification;
