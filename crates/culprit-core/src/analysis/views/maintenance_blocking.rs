//! Compose two existing explanations without treating a later native graph as historical lock ownership.

use crate::{MaintenanceBlockingReport, maintenance_blocking_report::maintenance_blocking_focus, telemetry::*};
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_protocol::DiagnosticEvidenceRef;

/// Storage authentication stays with the reader. The optional receipt must identify the exact retained point.
pub struct MaintenanceProgressEvidence<'a> {
    pub source: &'a CollectionDescription,
    pub observations: &'a [crate::Observation],
    pub observation: Option<&'a DiagnosticEvidenceRef>,
    pub read_complete: bool,
}

pub fn explain(
    progress: MaintenanceProgressEvidence<'_>,
    blocking: &ActivityFrameEvidence<'_>,
    roster: &culprit_model::Roster,
) -> Result<MaintenanceBlockingReport> {
    let focus = maintenance_blocking_focus(progress.source, blocking.source())?;
    validate_progress(&progress)?;
    if blocking.rows().any(|row| row.reference.is_none()) {
        return Err(locate_error!(invalid()));
    }
    let maintenance =
        super::maintenance_progress::explain_recorded(progress.source, progress.observations, progress.read_complete)?;
    let rows = blocking.rows().collect::<Vec<_>>();
    let closure =
        super::focused_blocking::explain_in_roster(blocking.source(), &rows, blocking.read_complete(), roster)?;
    Ok(culprit_checks::views::focused_blocking::paired_report(
        focus.parent.clone(),
        progress.observation.cloned(),
        maintenance,
        closure,
    ))
}

fn validate_progress(progress: &MaintenanceProgressEvidence<'_>) -> Result<()> {
    match (progress.observations, progress.observation) {
        ([], None) => Ok(()),
        ([point], Some(reference)) => {
            if !super::maintenance_progress::fits_source_scope(point, progress.source) || reference.row_ordinal != 0 {
                return Err(locate_error!(invalid()));
            }
            reference.validate_canonical_record(progress.source, &TelemetryRecord::Operational(point.clone()))?;
            Ok(())
        }
        _ => Err(locate_error!(invalid())),
    }
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
