//! A native maintenance point retains its actor and phase, without becoming completion or lock-owner history.
use culprit_core::{
    Error, MaintenanceProgressEntry, MaintenanceProgressReport, Metric, Result, format, t, telemetry::*,
};

pub fn explain(snapshot: &MaintenanceProgressSnapshot, read_complete: bool) -> Result<MaintenanceProgressReport> {
    if !snapshot.is_valid_read(read_complete) {
        return Err(Error::invalid(t!("view.maintenance_progress.invalid")));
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
    crate::views::yugabyte::maintenance_progress::snapshot_limitations(&snapshot.observations, &mut limitations);
    crate::views::postgres::maintenance_progress::snapshot_limitations(&snapshot.observations, &mut limitations);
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

pub(crate) fn entry(row: &MaintenanceProgressObservation) -> Result<MaintenanceProgressEntry> {
    let (native_explanation, metrics) = explain_work(&row.work)?;
    let (wait, wait_texts) = crate::views::postgres::maintenance_progress::wait_for_row(row);
    let (explanation, investigation, verify) = match wait_texts {
        Some(texts) => texts,
        None => {
            (native_explanation, t!("view.maintenance_progress.investigate"), t!("view.maintenance_progress.verify"))
        }
    };
    Ok(MaintenanceProgressEntry {
        observation_key: row.key()?,
        actor: row.actor.clone(),
        database_oid: row.database_oid.clone(),
        relation: row.relation_reference(),
        index: row.index_reference(),
        command: row.command,
        phase: row.phase.clone(),
        wait,
        title: t!("view.maintenance_progress.entry.title", session = &row.actor.session.id),
        explanation,
        metrics,
        investigation,
        verify,
    })
}

pub(crate) fn phase_metrics<'a>(fields: impl IntoIterator<Item = (&'a str, &'a Option<String>)>) -> Vec<Metric> {
    fields
        .into_iter()
        .filter_map(|(label, value)| {
            value.as_ref().map(|value| Metric::said_text(label, format::digits(value.clone())))
        })
        .collect()
}

fn explain_work(work: &MaintenanceProgressWork) -> Result<(String, Vec<Metric>)> {
    crate::views::postgres::maintenance_progress::try_explain_work(work)
        .or_else(|| crate::views::yugabyte::maintenance_progress::try_explain_work(work))
        .ok_or_else(|| Error::invalid(t!("view.maintenance_progress.invalid")))
}

#[cfg(test)]
mod tests;
