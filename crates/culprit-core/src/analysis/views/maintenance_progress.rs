//! A native maintenance point retains its actor and phase, without becoming completion or lock-owner history.
use crate::{MaintenanceProgressEntry, MaintenanceProgressReport, telemetry::*};
use culprit_model::{Error, Metric, Result, format, locate_error, t};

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
    crate::analysis::views::yugabyte::maintenance_progress::snapshot_limitations(
        &snapshot.observations,
        &mut limitations,
    );
    crate::analysis::views::postgres::maintenance_progress::snapshot_limitations(
        &snapshot.observations,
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
    crate::analysis::views::postgres::maintenance_progress::try_entry(&row.body)
        .or_else(|| crate::analysis::views::yugabyte::maintenance_progress::try_entry(&row.body))
        .ok_or_else(|| locate_error!(Error::invalid(t!("view.maintenance_progress.invalid"))))?
}

pub(crate) fn fits_source_scope(row: &crate::Observation, source: &CollectionDescription) -> bool {
    row.is_valid()
        && crate::analysis::views::postgres::maintenance_progress::fits_source_scope(&row.body, source)
            .or_else(|| crate::analysis::views::yugabyte::maintenance_progress::fits_source_scope(&row.body, source))
            .unwrap_or(false)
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

pub(crate) fn phase_metrics<'a>(fields: impl IntoIterator<Item = (&'a str, &'a Option<String>)>) -> Vec<Metric> {
    fields
        .into_iter()
        .filter_map(|(label, value)| {
            value.as_ref().map(|value| Metric::said_text(label, format::digits(value.clone())))
        })
        .collect()
}

#[cfg(test)]
mod tests;
