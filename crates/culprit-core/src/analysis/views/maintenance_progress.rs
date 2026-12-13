//! A native maintenance point retains its actor and phase, without becoming completion or lock-owner history.

use culprit_postgres_knowledge::{
    family::maintenance_command::MaintenanceCommand,
    maintenance_progress::{PostgresIndexBuildWait, PostgresMaintenanceProgressObservation},
};

use crate::{MaintenanceProgressEntry, MaintenanceProgressReport, telemetry::*};
use culprit_model::{
    ActivityKey,
    identity::{FocusedRequestBinding, FocusedRequestMembership, NativeIdentity},
};
use culprit_model::{Error, Metric, Result, locate_error, t};
use culprit_model::{i18n::ReportText, message};
use culprit_postgres_knowledge::maintenance_progress as postgres;

pub(crate) const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.maintenance_progress.title"));

pub fn explain(snapshot: &MaintenanceProgressSnapshot, read_complete: bool) -> Result<MaintenanceProgressReport> {
    if !snapshot.is_valid_read(read_complete) {
        return Err(locate_error!(Error::invalid(t!("view.maintenance_progress.invalid"))));
    }
    let mut limitations = vec![
        t!("view.maintenance_progress.limit.point"),
        t!("view.maintenance_progress.limit.cause"),
        t!("view.maintenance_progress.limit.objects"),
        t!("view.maintenance_progress.limit.disappearance"),
        t!("view.maintenance_progress.limit.background"),
    ];
    if !snapshot.context.has_qualified_local_owner() {
        limitations.push(t!("view.maintenance_progress.limit.current_scope"));
    }
    if !read_complete || snapshot.observations.len() != snapshot.coverage.records as usize {
        limitations.push(t!("view.maintenance_progress.limit.read"));
    }
    if !snapshot.coverage.complete_scope {
        limitations.push(t!("view.maintenance_progress.limit.sampled"));
    }
    crate::facts::maintenance_native_limitations(snapshot, &mut limitations);
    Ok(MaintenanceProgressReport {
        source: snapshot.source.clone(),
        context: snapshot.context.clone(),
        source_state: snapshot.coverage.state,
        source_reason: None,
        read_complete,
        native_rows: snapshot.coverage.records,
        observed_rows: snapshot.observations.len() as u32,
        binding: snapshot.result.binding,
        membership: snapshot.result.membership,
        title: REPORT_TITLE.display(),
        summary: summary(snapshot),
        limitations,
        entries: snapshot.observations.iter().map(entry).collect::<Result<_>>()?,
    })
}

fn summary(snapshot: &MaintenanceProgressSnapshot) -> String {
    match snapshot.result.binding {
        FocusedRequestBinding::ParticipantMissing => t!("view.maintenance_progress.summary.missing"),
        FocusedRequestBinding::ParticipantChanged => t!("view.maintenance_progress.summary.changed"),
        _ => match snapshot.result.membership {
            FocusedRequestMembership::Unavailable => t!("view.maintenance_progress.summary.unavailable"),
            FocusedRequestMembership::NotObserved => t!("view.maintenance_progress.summary.not_observed"),
            FocusedRequestMembership::Observed => match snapshot.result.binding {
                FocusedRequestBinding::Matched => t!("view.maintenance_progress.summary.matched"),
                FocusedRequestBinding::UnverifiedOriginalScope => t!("view.maintenance_progress.summary.unverified"),
                _ => t!("view.maintenance_progress.summary.independent"),
            },
        },
    }
}

pub(crate) fn entry(row: &crate::Observation) -> Result<MaintenanceProgressEntry> {
    row.maintenance_progress_entry()
}

pub(crate) fn fits_source_scope(row: &crate::Observation, source: &CollectionDescription) -> bool {
    row.maintenance_progress_fits(source)
}

pub(crate) fn blocking_entry(source: &CollectionDescription) -> Result<Option<MaintenanceProgressEntry>> {
    source.observation.maintenance_progress_in_blocking().map(entry_from_postgres).transpose()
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
