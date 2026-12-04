//! Native event counters describe the selected request's work, without deriving spill cost or resource limits.
use crate::{CurrentRequestWorkEntry, CurrentRequestWorkReport, telemetry::*};
use culprit_model::{Error, Metric, Result, format, locate_error, t};

pub fn explain(snapshot: &CurrentRequestWorkSnapshot, read_complete: bool) -> Result<CurrentRequestWorkReport> {
    if !snapshot.is_valid_read(read_complete) {
        return Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid"))));
    }
    let entries: Vec<CurrentRequestWorkEntry> = snapshot.observations.iter().map(entry).collect::<Result<_>>()?;
    let mut limitations = vec![t!("view.current_request_work.limit.point")];
    crate::analysis::views::mysql::current_request_work::profile_limitations(snapshot.profile, &mut limitations);
    limitations.push(t!("view.current_request_work.limit.disappearance"));
    crate::analysis::views::mssql::current_request_work::profile_limitations(snapshot.profile, &mut limitations);
    crate::analysis::views::postgres::current_request_work::profile_limitations(snapshot.profile, &mut limitations);
    if !snapshot.context.has_qualified_local_owner() {
        limitations.push(t!("view.current_request_work.limit.current_scope"));
    }
    if !read_complete || snapshot.observations.len() != snapshot.coverage.records as usize {
        limitations.push(t!("view.current_request_work.limit.read"));
    }
    if !snapshot.coverage.complete_scope {
        limitations.push(t!("view.current_request_work.limit.sampled"));
    }
    crate::analysis::views::mysql::current_request_work::observation_limitations_before_statement(
        &snapshot.observations,
        &mut limitations,
    );
    if entries.iter().any(|row| matches!(row.statement, DefinitionPayload::Unavailable { .. })) {
        limitations.push(t!("view.current_request_work.limit.statement"));
    }
    crate::analysis::views::mysql::current_request_work::observation_limitations_after_statement(
        &snapshot.observations,
        &mut limitations,
    );
    Ok(CurrentRequestWorkReport {
        source: snapshot.source.clone(),
        context: snapshot.context.clone(),
        source_state: snapshot.coverage.state,
        source_reason: None,
        read_complete,
        native_rows: snapshot.coverage.records,
        observed_rows: snapshot.observations.len() as u32,
        binding: snapshot.result.binding,
        membership: snapshot.result.membership,
        title: t!("view.current_request_work.title"),
        summary: summary(snapshot),
        limitations,
        entries,
    })
}

fn summary(snapshot: &CurrentRequestWorkSnapshot) -> String {
    match snapshot.result.binding {
        FocusedRequestBinding::ParticipantMissing => t!("view.current_request_work.summary.missing"),
        FocusedRequestBinding::ParticipantChanged => t!("view.current_request_work.summary.changed"),
        _ => match snapshot.result.membership {
            FocusedRequestMembership::Unavailable => t!("view.current_request_work.summary.unavailable"),
            FocusedRequestMembership::NotObserved => {
                crate::analysis::views::clickhouse::current_request_work::not_observed_summary(snapshot.profile)
                    .or_else(|| {
                        crate::analysis::views::postgres::current_request_work::not_observed_summary(snapshot.profile)
                    })
                    .or_else(|| {
                        crate::analysis::views::mssql::current_request_work::not_observed_summary(snapshot.profile)
                    })
                    .unwrap_or_else(|| t!("view.current_request_work.summary.not_observed"))
            }
            FocusedRequestMembership::Observed if snapshot.observations.is_empty() => {
                t!("view.current_request_work.summary.read_gap")
            }
            FocusedRequestMembership::Observed => match snapshot.result.binding {
                FocusedRequestBinding::Matched => t!("view.current_request_work.summary.matched"),
                FocusedRequestBinding::UnverifiedOriginalScope => t!("view.current_request_work.summary.unverified"),
                _ => t!("view.current_request_work.summary.independent"),
            },
        },
    }
}

fn entry(row: &crate::Observation) -> Result<CurrentRequestWorkEntry> {
    if !row.is_valid() {
        return Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid"))));
    }
    crate::analysis::views::clickhouse::current_request_work::try_entry(&row.body)
        .or_else(|| crate::analysis::views::mysql::current_request_work::try_entry(&row.body))
        .or_else(|| crate::analysis::views::postgres::current_request_work::try_entry(&row.body))
        .or_else(|| crate::analysis::views::mssql::current_request_work::try_entry(&row.body))
        .ok_or_else(|| locate_error!(Error::invalid(t!("view.current_request_work.invalid"))))?
}

pub(crate) struct Details {
    pub explanation: String,
    pub metrics: Vec<Metric>,
    pub investigation: String,
    pub verify: String,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_entry(
    observation_key: String,
    observed_at: String,
    actor: ActivityKey,
    database: String,
    scope: ActivityScopeBasis,
    statement_identity: NativeIdentity,
    statement: DefinitionPayload,
    title: Option<String>,
    details: Details,
) -> CurrentRequestWorkEntry {
    let title = title.unwrap_or_else(|| t!("view.current_request_work.entry.title", session = &actor.session.id));
    CurrentRequestWorkEntry {
        observation_key,
        observed_at,
        actor,
        database,
        scope,
        statement_identity,
        statement,
        title,
        explanation: details.explanation,
        metrics: details.metrics,
        investigation: details.investigation,
        verify: details.verify,
    }
}

pub(crate) fn counter_metrics<'a>(fields: impl IntoIterator<Item = (&'a str, &'a Option<String>)>) -> Vec<Metric> {
    fields
        .into_iter()
        .filter_map(|(label, value)| {
            value.as_ref().map(|value| Metric::said_text(label, format::digits(value.clone())))
        })
        .collect()
}

#[cfg(test)]
mod tests;
