//! A native maintenance point retains its actor and phase, without becoming completion or lock-owner history.

use crate::{MaintenanceProgressEntry, MaintenanceProgressReport, telemetry::*};
use culprit_model::{Error, Result, locate_error, t};

use culprit_model::StateSourceCoverage;
use culprit_postgres_knowledge::family::maintenance_progress::ProgressCapture;
use culprit_protocol::{NativeReadContext, request_work::FocusedRequestRead};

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
    if !result.accepts_progress(&context, coverage, rows, read_complete) {
        return Err(locate_error!(invalid()));
    }
    let mut native_limits = Vec::new();
    let observations =
        rows.iter().map(|row| row.maintenance_progress_entry(&mut native_limits)).collect::<Result<_>>()?;
    culprit_checks::views::maintenance_progress::report(
        FocusedRequestRead { context, coverage: coverage.clone(), outcome: result.outcome(), observations },
        read_complete,
        native_limits,
    )
}

fn invalid() -> Error {
    Error::invalid(t!("view.maintenance_progress.invalid"))
}

#[cfg(test)]
mod tests;
