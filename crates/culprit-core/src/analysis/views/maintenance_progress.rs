//! A native maintenance point retains its actor and phase, without becoming completion or lock-owner history.
use crate::{MaintenanceProgressEntry, MaintenanceProgressReport, telemetry::*};
use crate::{
    ObservationBody,
    facts::{EngineFact, PostgresFact, YugabyteFact},
};
use culprit_model::{Error, Metric, Result, locate_error, t};
use culprit_postgres_knowledge::maintenance_progress as postgres;
use culprit_yugabyte_knowledge::maintenance_progress as yugabyte;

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
    if snapshot.observations.iter().any(|row| {
        matches!(&row.body, ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::MaintenanceProgress(_))))
    }) {
        limitations.push(yugabyte::limitation());
    }
    postgres::limitations(
        snapshot.observations.iter().filter_map(|row| match &row.body {
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgress(row))) => Some(&row.work),
            _ => None,
        }),
        &mut limitations,
    );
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
        title: t!("view.maintenance_progress.title"),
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
    if !row.is_valid() {
        return Err(locate_error!(Error::invalid(t!("view.maintenance_progress.invalid"))));
    }
    match &row.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgress(row))) => {
            entry_from_postgres(row)
        }
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::MaintenanceProgress(row))) => {
            let key = row.key()?;
            let (explanation, metrics) = yugabyte::explain_work(&row.progress);
            Ok(build_entry(
                key,
                row.actor.clone(),
                row.database_oid.clone(),
                row.relation_reference(),
                row.index_reference(),
                row.command,
                row.phase.clone(),
                None,
                None,
                explanation,
                metrics,
            ))
        }
        _ => Err(locate_error!(Error::invalid(t!("view.maintenance_progress.invalid")))),
    }
}

pub(crate) fn fits_source_scope(row: &crate::Observation, source: &CollectionDescription) -> bool {
    row.is_valid()
        && match &row.body {
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgress(row))) => {
                row.fits_source_scope(source)
            }
            ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::MaintenanceProgress(row))) => {
                row.fits_source_scope(source)
            }
            _ => false,
        }
}

pub(crate) fn blocking_entry(source: &CollectionDescription) -> Result<Option<MaintenanceProgressEntry>> {
    crate::facts::postgres::blocking_maintenance_progress(&source.observation).map(entry_from_postgres).transpose()
}

fn entry_from_postgres(row: &PostgresMaintenanceProgressObservation) -> Result<MaintenanceProgressEntry> {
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
    wait_texts: Option<(String, String, String)>,
    native_explanation: String,
    metrics: Vec<Metric>,
) -> MaintenanceProgressEntry {
    let (explanation, investigation, verify) = match wait_texts {
        Some(texts) => texts,
        None => {
            (native_explanation, t!("view.maintenance_progress.investigate"), t!("view.maintenance_progress.verify"))
        }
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
