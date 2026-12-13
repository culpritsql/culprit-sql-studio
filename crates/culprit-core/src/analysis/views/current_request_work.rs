//! Native event counters describe the selected request's work, without deriving spill cost or resource limits.

use crate::telemetry::*;
use culprit_check_kit::request_work::RequestWorkDetails;
use culprit_model::{
    ActivityKey, ActivityScopeBasis,
    identity::{FocusedRequestBinding, FocusedRequestMembership, NativeIdentity},
    plan::DefinitionPayload,
};
use culprit_model::{Error, Result, locate_error, t};
use culprit_model::{i18n::ReportText, message};
use culprit_mssql::request_work as mssql;
use culprit_mysql_knowledge::request_work as mysql;
use culprit_postgres_knowledge::request_work as postgres;
use culprit_protocol::reports::current_request_work_report::{CurrentRequestWorkEntry, CurrentRequestWorkReport};

pub fn explain(snapshot: &CurrentRequestWorkSnapshot, read_complete: bool) -> Result<CurrentRequestWorkReport> {
    if !snapshot.is_valid_read(read_complete) {
        return Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid"))));
    }
    let entries: Vec<CurrentRequestWorkEntry> =
        snapshot.observations.iter().map(crate::Observation::request_work_entry).collect::<Result<_>>()?;
    let mut limitations = vec![ReportText::from(message!("view.current_request_work.limit.point"))];
    if snapshot.profile == CurrentRequestWorkProfile::MysqlStatementEvent {
        limitations.extend(mysql::limitations());
    }
    limitations.push(ReportText::from(message!("view.current_request_work.limit.disappearance")));
    match snapshot.profile {
        CurrentRequestWorkProfile::MssqlRequest => limitations.extend(mssql::limitations()),
        CurrentRequestWorkProfile::PostgresCopy => limitations.extend(postgres::limitations()),
        _ => {}
    }
    if !snapshot.context.has_qualified_local_owner() {
        limitations.push(ReportText::from(message!("view.current_request_work.limit.current_scope")));
    }
    if !read_complete || snapshot.observations.len() != snapshot.coverage.records as usize {
        limitations.push(ReportText::from(message!("view.current_request_work.limit.read")));
    }
    if !snapshot.coverage.complete_scope {
        limitations.push(ReportText::from(message!("view.current_request_work.limit.sampled")));
    }
    let statement_events = || snapshot.observations.iter().filter_map(|row| row.body.statement_event_work());
    mysql::limitations_before_statement(
        statement_events().map(|row| (row.scope == ActivityScopeBasis::SessionDatabase, row.work.as_ref())),
        &mut limitations,
    );
    if entries.iter().any(|row| matches!(row.statement, DefinitionPayload::Unavailable { .. })) {
        limitations.push(ReportText::from(message!("view.current_request_work.limit.statement")));
    }
    mysql::limitations_after_statement(statement_events().map(|row| row.work.as_ref()), &mut limitations);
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
            FocusedRequestMembership::NotObserved => snapshot.profile.not_observed_summary(),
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
    details: RequestWorkDetails,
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

#[cfg(test)]
mod tests;
