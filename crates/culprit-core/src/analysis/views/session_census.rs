//! One original native census remains informational: sessions, requests and connections are distinct populations.

use crate::telemetry::*;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::{ActivityKey, identity::SessionLifecycle};
use culprit_model::{Result, format, t};
use culprit_protocol::reports::session_census_report::{
    SessionCensusEntry, SessionCensusField as Field, SessionCensusReport,
};
use culprit_protocol::{ActivityPopulation, ActivityWaitOwner, activity::ActivityCounters};
use std::collections::BTreeSet;
mod client_groups;

pub const MAX_CENSUS_PRESENTED_ROWS: usize = 256;

pub fn explain(read: &ActivityCensusRead) -> Result<SessionCensusReport> {
    explain_frame(&read.frame()?)
}

pub fn explain_frame(frame: &ActivityFrameEvidence<'_>) -> Result<SessionCensusReport> {
    let native = frame.native();
    let rows = frame.rows().collect::<Vec<_>>();
    let observed_sessions = rows.iter().map(|row| &row.observation.key.session).collect::<BTreeSet<_>>().len() as u32;
    let observed_requests = rows.iter().filter(|row| row.observation.key.request.is_some()).count() as u32;
    let observed_active_sessions = rows
        .iter()
        .filter(|row| !row.observation.idle)
        .map(|row| &row.observation.key.session)
        .collect::<BTreeSet<_>>()
        .len() as u32;
    let observed_blocked_sessions = rows
        .iter()
        .filter(|row| {
            row.observation.wait.as_ref().is_some_and(|wait| wait.owners.iter().any(ActivityWaitOwner::is_blocker))
        })
        .map(|row| &row.observation.key.session)
        .collect::<BTreeSet<_>>()
        .len() as u32;
    let entries = rows.iter().take(MAX_CENSUS_PRESENTED_ROWS).map(entry).collect();
    let limited = rows.len() > MAX_CENSUS_PRESENTED_ROWS;
    let gap = !frame.read_complete() || rows.len() as u32 != native.observations;
    let source_state =
        if gap && matches!(native.coverage.state, SourceState::Collected | SourceState::Empty | SourceState::Partial) {
            SourceState::Partial
        } else {
            native.coverage.state
        };
    let mut limitations = vec![
        t!("view.session_census.limit.point"),
        t!("view.session_census.limit.relationships"),
        t!("view.session_census.limit.client"),
        t!("view.session_census.limit.database_ids"),
    ];
    if rows.iter().any(|row|matches!(row.observation.session_context.as_deref().and_then(|context|context.native.as_deref()),Some(SessionNativeContext::Mssql(native)) if native.idle_connection.is_some())) {
        limitations.push(t!("view.session_census.idle_connection.limit"));
    }
    if native.population != ActivityPopulation::UserSessionsCurrentRequestsAndBlockers {
        limitations.push(t!("view.session_census.limit.population"));
    }
    if !native.coverage.complete_scope || gap {
        limitations.push(t!("view.session_census.limit.coverage"));
    }
    if limited {
        limitations.push(t!("view.session_census.limit.presentation"));
    }
    let clients = client_groups::explain(frame)?;
    Ok(SessionCensusReport {
        context: frame.context(),
        observed_at: native.at.clone(),
        scope: native.scope,
        population: native.population,
        native_source: native.coverage.clone(),
        sources: vec![SourceOutcome {
            source: native.coverage.source_id()?,
            state: source_state,
            reason: (if gap {
                Some(culprit_model::message!("view.session_census.limit.read"))
            } else {
                native.coverage.stopped.map(|stop| stop.message())
            })
            .map(culprit_model::LocalizedText::new),
        }],
        native_rows: native.native_rows,
        observed_rows: rows.len() as u32,
        observed_sessions,
        observed_requests,
        observed_active_sessions,
        observed_blocked_sessions,
        presented_rows: rows.len().min(MAX_CENSUS_PRESENTED_ROWS) as u32,
        read_complete: frame.read_complete(),
        entries_limited: limited,
        title: t!("view.session_census.title"),
        summary: if rows.is_empty() {
            t!("view.session_census.summary.no_rows")
        } else {
            t!(
                "view.session_census.summary.recorded",
                sessions = format::digits(observed_sessions.to_string()),
                requests = format::digits(observed_requests.to_string())
            )
        },
        limitations,
        entries,
        client_groups: clients.captured,
        recent_clients: clients.recent,
    })
}

fn lifecycle(value: SessionLifecycle) -> String {
    match value {
        SessionLifecycle::Running => t!("view.session_census.state.running"),
        SessionLifecycle::Idle => t!("view.session_census.state.idle"),
        SessionLifecycle::PoolResetPrelogin => t!("view.session_census.state.pool_reset"),
        SessionLifecycle::Connecting => t!("view.session_census.state.connecting"),
        SessionLifecycle::Unknown => t!("view.session_census.state.unknown"),
    }
}
fn entry(row: &ActivityFrameRow<'_>) -> SessionCensusEntry {
    let point = row.observation;
    let client = point.client.as_ref();
    let context = point.session_context.as_deref();
    let native_context = context.and_then(|context| context.native.as_deref());
    let (session_database_id, session_database_name, request_database_id) = match native_context {
        Some(SessionNativeContext::Mssql(native)) => (
            native.session_database_id.clone(),
            native.session_database_name.clone(),
            native.request_database_id.clone(),
        ),
        Some(SessionNativeContext::Postgres(native)) => {
            (native.database_oid.clone(), native.database_name.clone(), None)
        }
        Some(SessionNativeContext::Mysql(native)) => (None, native.default_database.clone(), None),
        None => (None, None, None),
    };
    let mut fields = vec![
        Field::text("actor_state", t!("view.session_census.field.actor_state"), Some(point.state.clone())),
        Field::text("database", t!("view.session_census.field.database"), point.database.clone()),
        Field::text("session_database_id", t!("view.session_census.field.session_database_id"), session_database_id),
        Field::text(
            "session_database_name",
            t!("view.session_census.field.session_database_name"),
            session_database_name,
        ),
        Field::text("request_database_id", t!("view.session_census.field.request_database_id"), request_database_id),
        Field::text(
            "application",
            t!("view.session_census.field.application"),
            client.and_then(|value| value.application.clone()),
        ),
        Field::text("login", t!("view.session_census.field.login"), client.and_then(|value| value.user.clone())),
        Field::text("host", t!("view.session_census.field.host"), client.and_then(|value| value.host.clone())),
        Field::text(
            "library",
            t!("view.session_census.field.library"),
            context.and_then(|value| value.client_library.clone()),
        ),
        Field::number(
            "client_process",
            t!("view.session_census.field.client_process"),
            context.and_then(|value| value.client_process_id.as_deref()),
        ),
        Field::number(
            "login_age_ms",
            t!("view.session_census.field.login_age"),
            context.and_then(|value| value.login_age_ms.as_deref()),
        ),
        Field::number(
            "last_start_age_ms",
            t!("view.session_census.field.last_start_age"),
            point.last_request_age_ms.as_deref(),
        ),
        Field::number(
            "last_end_age_ms",
            t!("view.session_census.field.last_end_age"),
            context.and_then(|value| value.last_request_end_age_ms.as_deref()),
        ),
        Field::number(
            "current_elapsed_ms",
            t!("view.session_census.field.current_elapsed"),
            point.elapsed_ms.as_deref().filter(|_| point.key.request.is_some()),
        ),
        Field::number(
            "open_transactions",
            t!("view.session_census.field.open_transactions"),
            point.open_transactions.as_ref().map(|value| value.to_string()).as_deref(),
        ),
    ];
    append_counter_fields(&mut fields, &point.session_counters, CounterLifetime::Session);
    if let Some(counters) = &point.request_counters {
        append_counter_fields(&mut fields, counters, CounterLifetime::CurrentRequest);
    }
    append_participant_fields(&mut fields, native_context, &point.key);
    SessionCensusEntry {
        activity: point.key.clone(),
        reference: row.reference.cloned(),
        scope: point.scope,
        idle: point.idle,
        title: match &point.key.request {
            Some(request) => {
                t!("view.session_census.entry.request", session = &point.key.session.id, request = &request.id)
            }
            None => t!("view.session_census.entry.session", session = &point.key.session.id),
        },
        state: context.map_or_else(|| t!("view.session_census.state.unknown"), |context| lifecycle(context.lifecycle)),
        fields,
    }
}
fn append_participant_fields(fields: &mut Vec<Field>, native: Option<&SessionNativeContext>, key: &ActivityKey) {
    match native {
        Some(SessionNativeContext::Mssql(native)) => native.append_census_fields(fields),
        Some(SessionNativeContext::Postgres(native)) => fields.extend([
            Field::text("backend_type", t!("view.session_census.field.backend_type"), native.backend_type.clone()),
            Field::text(
                "backend_started_utc",
                t!("view.session_census.field.backend_start"),
                Some(key.session.generation.clone()),
            ),
        ]),
        Some(SessionNativeContext::Mysql(native)) => fields.extend([
            Field::text("thread_type", t!("view.session_census.field.thread_type"), native.thread_type.clone()),
            Field::text("thread_name", t!("view.session_census.field.thread_name"), native.thread_name.clone()),
            Field::text(
                "session_default_schema",
                t!("view.session_census.field.default_schema"),
                native.default_database.clone(),
            ),
            Field::text(
                "current_statement_schema",
                t!("view.session_census.field.request_schema"),
                native.request_schema.clone(),
            ),
        ]),
        None => (),
    }
}
#[derive(Clone, Copy)]
enum CounterLifetime {
    Session,
    CurrentRequest,
}
fn append_counter_fields(fields: &mut Vec<Field>, counters: &ActivityCounters, lifetime: CounterLifetime) {
    let (prefix, labels) = match lifetime {
        CounterLifetime::CurrentRequest => (
            "request",
            [
                t!("view.session_census.field.request_cpu"),
                t!("view.session_census.field.request_logical_reads"),
                t!("view.session_census.field.request_physical_reads"),
                t!("view.session_census.field.request_writes"),
            ],
        ),
        CounterLifetime::Session => (
            "session",
            [
                t!("view.session_census.field.session_cpu"),
                t!("view.session_census.field.session_logical_reads"),
                t!("view.session_census.field.session_physical_reads"),
                t!("view.session_census.field.session_writes"),
            ],
        ),
    };
    fields.extend(
        [
            (&counters.cpu_ms, "cpu"),
            (&counters.logical_reads, "logical_reads"),
            (&counters.physical_reads, "physical_reads"),
            (&counters.writes, "writes"),
        ]
        .into_iter()
        .zip(labels)
        .map(|((value, key), label)| Field::number(&format!("{prefix}_{key}"), label, value.as_deref())),
    );
    if matches!(lifetime, CounterLifetime::CurrentRequest)
        && let Some(value) = counters.page_server_reads.as_deref()
    {
        fields.push(Field::number(
            "request_page_server_reads",
            t!("view.session_census.field.request_page_server_reads"),
            Some(value),
        ));
    }
}

#[cfg(test)]
mod tests;
