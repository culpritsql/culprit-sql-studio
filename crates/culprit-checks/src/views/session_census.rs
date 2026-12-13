//! Report a retained census using its session index, preserving request and session lifetimes.
use super::activity::ActivityRead;
use culprit_model::{ActivityScopeBasis, Result, SourceOutcome, SourceState, format, identity::SessionLifecycle, t};
use culprit_protocol::{
    ActivityPopulation, ActivityWaitOwner, DiagnosticEvidenceRef,
    activity::{ActivityCounters, ActivityFrameEntry, ActivityIdentity, ActivitySessionContext},
    reports::session_census_report::{
        SessionCensusClientGroups, SessionCensusEntry, SessionCensusField as Field, SessionCensusRecentClients,
        SessionCensusReport,
    },
};

pub mod client_groups;

pub const MAX_CENSUS_PRESENTED_ROWS: usize = 256;

pub struct ClientReports {
    pub captured: SessionCensusClientGroups,
    pub recent: SessionCensusRecentClients,
}

pub fn explain<'a, Row: ActivityFrameEntry + 'a>(
    frame: ActivityRead<'_, 'a, Row>,
    clients: ClientReports,
    idle: impl Fn(&Row) -> bool,
    native_limitation: Option<culprit_model::i18n::Message>,
    entry: impl Fn(&'a Row, Option<&'a DiagnosticEvidenceRef>) -> SessionCensusEntry,
) -> Result<SessionCensusReport> {
    let native = frame.native;
    let rows = frame.index.by_key();
    let sessions = frame.index.by_session();
    let observed_sessions = sessions.len() as u32;
    let observed_requests = rows.keys().filter(|key| key.request.is_some()).count() as u32;
    let observed_active_sessions =
        sessions.values().filter(|actors| actors.iter().any(|row| !idle(row))).count() as u32;
    let observed_blocked_sessions = sessions
        .values()
        .filter(|actors| actors.iter().any(|row| row.blocking_owners().iter().any(ActivityWaitOwner::is_blocker)))
        .count() as u32;
    let entries = rows
        .iter()
        .take(MAX_CENSUS_PRESENTED_ROWS)
        .map(|(key, &row)| entry(row, frame.references.get(key).copied()))
        .collect();
    let limited = rows.len() > MAX_CENSUS_PRESENTED_ROWS;
    let gap = !frame.read_complete || rows.len() as u32 != native.observations;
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
    if let Some(note) = native_limitation {
        limitations.push(note.render());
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
    Ok(SessionCensusReport {
        context: frame.context,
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
        read_complete: frame.read_complete,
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

pub struct Participant<'a, Native> {
    pub point: ActivityIdentity<'a>,
    pub context: Option<&'a ActivitySessionContext<Native>>,
    pub scope: ActivityScopeBasis,
    pub open_transactions: Option<u32>,
    pub session_database_id: Option<&'a str>,
    pub session_database_name: Option<&'a str>,
    pub request_database_id: Option<&'a str>,
}

impl<Native> Participant<'_, Native> {
    pub fn entry(self, reference: Option<&DiagnosticEvidenceRef>) -> SessionCensusEntry {
        let point = self.point;
        let client = point.client;
        let context = self.context;
        let mut fields = vec![
            Field::text("actor_state", t!("view.session_census.field.actor_state"), Some(point.state.to_owned())),
            Field::text("database", t!("view.session_census.field.database"), point.database.map(str::to_owned)),
            Field::text(
                "session_database_id",
                t!("view.session_census.field.session_database_id"),
                self.session_database_id.map(str::to_owned),
            ),
            Field::text(
                "session_database_name",
                t!("view.session_census.field.session_database_name"),
                self.session_database_name.map(str::to_owned),
            ),
            Field::text(
                "request_database_id",
                t!("view.session_census.field.request_database_id"),
                self.request_database_id.map(str::to_owned),
            ),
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
                point.last_request_age_ms,
            ),
            Field::number(
                "last_end_age_ms",
                t!("view.session_census.field.last_end_age"),
                context.and_then(|value| value.last_request_end_age_ms.as_deref()),
            ),
            Field::number(
                "current_elapsed_ms",
                t!("view.session_census.field.current_elapsed"),
                point.elapsed_ms.filter(|_| point.key.request.is_some()),
            ),
            Field::number(
                "open_transactions",
                t!("view.session_census.field.open_transactions"),
                self.open_transactions.as_ref().map(|value| value.to_string()).as_deref(),
            ),
        ];
        append_counter_fields(&mut fields, point.session_counters, CounterLifetime::Session);
        if let Some(counters) = point.request_counters {
            append_counter_fields(&mut fields, counters, CounterLifetime::CurrentRequest);
        }
        SessionCensusEntry {
            activity: point.key.clone(),
            reference: reference.cloned(),
            scope: self.scope,
            idle: point.idle,
            title: match &point.key.request {
                Some(request) => {
                    t!("view.session_census.entry.request", session = &point.key.session.id, request = &request.id)
                }
                None => t!("view.session_census.entry.session", session = &point.key.session.id),
            },
            state: context
                .map_or_else(|| t!("view.session_census.state.unknown"), |context| lifecycle(context.lifecycle)),
            fields,
        }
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
