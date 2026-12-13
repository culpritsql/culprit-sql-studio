//! A native maintenance point retains its actor and phase, without becoming completion or lock-owner history.

use culprit_postgres_knowledge::{
    family::maintenance_command::MaintenanceCommand,
    maintenance_progress::{PostgresIndexBuildWait, PostgresMaintenanceProgressObservation},
};

use crate::{MaintenanceProgressEntry, MaintenanceProgressReport, telemetry::*};
use culprit_model::{ActivityKey, identity::NativeIdentity};
use culprit_model::{Error, Metric, Result, locate_error, t};
use culprit_model::{i18n::ReportText, message};
use culprit_postgres_knowledge::maintenance_progress as postgres;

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
    Ok(culprit_checks::views::maintenance_progress::report(
        FocusedRequestRead { context, coverage: coverage.clone(), outcome: result.outcome(), observations },
        read_complete,
        native_limits,
    ))
}

fn invalid() -> Error {
    Error::invalid(t!("view.maintenance_progress.invalid"))
}

pub(crate) fn fits_source_scope(row: &crate::Observation, source: &CollectionDescription) -> bool {
    row.maintenance_progress_fits(source)
}

pub(crate) fn blocking_entry(source: &CollectionDescription) -> Result<Option<MaintenanceProgressEntry>> {
    source.maintenance_progress_in_blocking().map(entry_from_postgres).transpose()
}

pub(crate) fn entry_from_postgres(row: &PostgresMaintenanceProgressObservation) -> Result<MaintenanceProgressEntry> {
    let observation_key = row.key()?;
    let (native_explanation, metrics) = postgres::explain_work(&row.work);
    let wait = row.postgres_index_wait();
    let wait_texts = wait.as_ref().map(|w| postgres::explain_wait(w.phase));
    Ok(build_entry(
        observation_key,
        row.actor.clone(),
        row.database_oid.clone(),
        row.relation_reference(),
        row.index_reference(),
        row.command,
        row.phase.clone(),
        wait,
        wait_texts,
        native_explanation,
        metrics,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_entry(
    observation_key: String,
    actor: ActivityKey,
    database_oid: String,
    relation: Option<NativeIdentity>,
    index: Option<NativeIdentity>,
    command: MaintenanceCommand,
    phase: String,
    wait: Option<PostgresIndexBuildWait>,
    wait_texts: Option<(ReportText, ReportText, ReportText)>,
    native_explanation: ReportText,
    metrics: Vec<Metric>,
) -> MaintenanceProgressEntry {
    let (explanation, investigation, verify) = match wait_texts {
        Some(texts) => texts,
        None => (
            native_explanation,
            ReportText::from(message!("view.maintenance_progress.investigate")),
            ReportText::from(message!("view.maintenance_progress.verify")),
        ),
    };
    let title = t!("view.maintenance_progress.entry.title", session = &actor.session.id);
    MaintenanceProgressEntry {
        observation_key,
        actor,
        database_oid,
        relation,
        index,
        command,
        phase,
        wait,
        title,
        explanation,
        metrics,
        investigation,
        verify,
    }
}

#[cfg(test)]
mod tests;
