//! A native maintenance point retains its actor and phase, without becoming completion or lock-owner history.

use crate::{MaintenanceProgressReport, telemetry::*};
use culprit_model::{Error, Result, StateSourceCoverage, locate_error, t};
use culprit_postgres_knowledge::family::maintenance_progress::prepare_progress_read;
use culprit_protocol::NativeReadContext;

pub fn explain(snapshot: &MaintenanceProgressSnapshot, read_complete: bool) -> Result<MaintenanceProgressReport> {
    if snapshot.source != snapshot.coverage.source {
        return Err(locate_error!(invalid()));
    }
    explain_read(snapshot.context.clone(), &snapshot.coverage, &snapshot.result, &snapshot.observations, read_complete)
}

pub(crate) fn explain_recorded(
    source: &CollectionDescription,
    rows: &[crate::Observation],
    read_complete: bool,
) -> Result<MaintenanceProgressReport> {
    let Some((header, result)) = source.observation.maintenance_progress_result() else {
        return Err(locate_error!(invalid()));
    };
    let [coverage] = header.sources.as_slice() else { return Err(locate_error!(invalid())) };
    explain_read(source.snapshot_read_context()?, coverage, result, rows, read_complete)
}

fn explain_read(
    context: NativeReadContext,
    coverage: &StateSourceCoverage,
    result: &FocusedRequestResult,
    rows: &[crate::Observation],
    read_complete: bool,
) -> Result<MaintenanceProgressReport> {
    let (read, native_limits) =
        prepare_progress_read(context, coverage, result, rows, read_complete, invalid, |row, limits| {
            row.maintenance_progress_entry(limits)
        })?;
    culprit_checks::views::maintenance_progress::report(read, read_complete, native_limits)
}

fn invalid() -> Error {
    Error::invalid(t!("view.maintenance_progress.invalid"))
}

#[cfg(test)]
mod tests;
