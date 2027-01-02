//! Report a retained census using its session index, preserving request and session lifetimes.
use culprit_check_kit::own_session::{OwnSession, SessionRow};
use culprit_model::{Result, format, identity::SessionLifecycle, plan::ActivityClient, t};
use culprit_protocol::{
    ActivityPopulation, DiagnosticEvidenceRef,
    activity::{
        ActivityCounters, ActivityFrameEvidence, ActivityLock, MOST_SESSIONS, NativeSessionDetails, RequestPoint,
    },
    own_rows::Lends,
    reports::session_census_report::{
        SessionCensusClientGroups, SessionCensusEntry, SessionCensusField as Field, SessionCensusRecentClients,
        SessionCensusReport,
    },
};

pub mod client_groups;

/// Everybody whom a poll lists.
pub const MAX_CENSUS_PRESENTED_ROWS: usize = MOST_SESSIONS as usize;

struct ClientReports {
    captured: SessionCensusClientGroups,
    recent: SessionCensusRecentClients,
}

/// Every session of one server, in the words of the engine that recorded them. The caller knows whose they are.
pub fn explain<'a, Own, Native, Lock, Source>(
    frame: &ActivityFrameEvidence<'a, RequestPoint<Native, Lock>, Source>,
) -> Result<SessionCensusReport>
where
    Own: OwnSession,
    Native: NativeSessionDetails + Lends<Own> + 'a,
    Lock: ActivityLock + 'a,
{
    let native = frame.native();
    let rows = frame.index().by_key();
    let recent = Own::recent();
    let of = recent.as_ref().map(|recent| recent.of);
    let clients =
        client_groups::explain(frame, |row| client_groups::observed(row, of), recent.map(|recent| recent.policy))?;
    let own_limitation = rows.values().find_map(|row| own_part::<Own, _, _>(row)?.limitation());
    let sessions = frame.index().by_session();
    let observed_sessions = sessions.len() as u32;
    let observed_requests = rows.keys().filter(|key| key.request.is_some()).count() as u32;
    let observed_active_sessions = frame.index().sessions_with(|row| !row.idle);
    let entries = rows
        .iter()
        .take(MAX_CENSUS_PRESENTED_ROWS)
        .map(|(key, &row)| entry::<Own, _, _>(row, frame.references().get(key).copied()))
        .collect();
    let limited = rows.len() > MAX_CENSUS_PRESENTED_ROWS;
    let gap = !frame.read_complete() || rows.len() as u32 != native.observations;
    let mut outcome = frame.outcome()?;
    outcome.reason = (if gap {
        Some(culprit_model::message!("view.session_census.limit.read"))
    } else {
        let stopped = native.coverage.stopped.map(|stop| stop.message());
        match (stopped, native.coverage.missing_rows_message()) {
            (Some(stopped), Some(missing)) => Some(culprit_model::i18n::Message::paragraph(vec![stopped, missing])),
            (stopped, missing) => stopped.or(missing),
        }
    })
    .map(culprit_model::LocalizedText::new);
    let mut limitations = vec![
        t!("view.session_census.limit.point"),
        t!("view.session_census.limit.relationships"),
        t!("view.session_census.limit.client"),
        t!("view.session_census.limit.database_ids"),
    ];
    if let Some(note) = own_limitation {
        limitations.push(note.render());
    }
    if native.population != ActivityPopulation::UserSessionsCurrentRequestsAndBlockers {
        limitations.push(t!("view.session_census.limit.population"));
    }
    if !native.coverage.complete_scope || gap {
        limitations.push(t!("view.session_census.limit.coverage"));
    }
    if limited {
        limitations.push(presentation_limit());
    }
    Ok(SessionCensusReport {
        context: frame.context().clone(),
        observed_at: native.at.clone(),
        scope: native.scope,
        population: native.population,
        native_source: native.coverage.clone(),
        sources: vec![outcome],
        native_rows: native.native_rows,
        observed_rows: rows.len() as u32,
        observed_sessions,
        observed_requests,
        observed_active_sessions,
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

fn presentation_limit() -> String {
    t!("view.session_census.limit.presentation", limit = format::digits(MAX_CENSUS_PRESENTED_ROWS.to_string()))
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

/// What only the session's own engine recorded about it.
fn own_part<Own, Native: Lends<Own>, Lock>(row: &RequestPoint<Native, Lock>) -> Option<&Own> {
    row.session_context.as_deref()?.native.as_deref()?.lend()
}

fn shared_part<Native, Lock>(row: &RequestPoint<Native, Lock>) -> SessionRow<'_> {
    SessionRow {
        key: &row.key,
        command: row.command.as_deref(),
        client: row.client.as_ref(),
        counters: &row.session_counters,
        last_request_end_age_ms: row.session_context.as_deref().and_then(|context| context.last_request_end_age_ms),
    }
}

fn entry<Own, Native, Lock>(
    row: &RequestPoint<Native, Lock>,
    reference: Option<&DiagnosticEvidenceRef>,
) -> SessionCensusEntry
where
    Own: OwnSession,
    Native: NativeSessionDetails + Lends<Own>,
    Lock: ActivityLock,
{
    let own = own_part::<Own, _, _>(row);
    let databases = own.map(Own::databases).unwrap_or_default();
    let point = row.activity_identity();
    let client = point.client.map(ActivityClient::shown).unwrap_or_default();
    let context = row.session_context.as_deref();
    let mut fields = vec![
        Field::text("actor_state", t!("view.session_census.field.actor_state"), Some(point.state.to_owned())),
        Field::text("database", t!("view.session_census.field.database"), point.database.map(str::to_owned)),
        Field::text(
            "session_database_id",
            t!("view.session_census.field.session_database_id"),
            databases.session_id.map(str::to_owned),
        ),
        Field::text(
            "session_database_name",
            t!("view.session_census.field.session_database_name"),
            databases.session_name.map(str::to_owned),
        ),
        Field::text(
            "request_database_id",
            t!("view.session_census.field.request_database_id"),
            databases.request_id.map(str::to_owned),
        ),
        Field::text("application", t!("view.session_census.field.application"), client.application.map(String::from)),
        Field::text("login", t!("view.session_census.field.login"), client.user.map(String::from)),
        Field::text("host", t!("view.session_census.field.host"), client.host.map(String::from)),
        Field::text(
            "library",
            t!("view.session_census.field.library"),
            context.and_then(|value| value.client_library.as_ref()).map(|name| name.shown().into()),
        ),
        Field::number(
            "client_process",
            t!("view.session_census.field.client_process"),
            context.and_then(|value| value.client_process_id.as_deref()),
        ),
        Field::number(
            "login_age_ms",
            t!("view.session_census.field.login_age"),
            context.and_then(|value| value.login_age_ms).map(String::from).as_deref(),
        ),
        Field::number(
            "last_start_age_ms",
            t!("view.session_census.field.last_start_age"),
            point.last_request_age_ms.map(String::from).as_deref(),
        ),
        Field::number(
            "last_end_age_ms",
            t!("view.session_census.field.last_end_age"),
            context.and_then(|value| value.last_request_end_age_ms).map(String::from).as_deref(),
        ),
        Field::number(
            "current_elapsed_ms",
            t!("view.session_census.field.current_elapsed"),
            point.elapsed_ms.filter(|_| point.key.request.is_some()).map(String::from).as_deref(),
        ),
        Field::number(
            "open_transactions",
            t!("view.session_census.field.open_transactions"),
            row.open_transactions.as_ref().map(|value| value.to_string()).as_deref(),
        ),
    ];
    append_counter_fields(&mut fields, point.session_counters, CounterLifetime::Session);
    if let Some(counters) = point.request_counters {
        append_counter_fields(&mut fields, counters, CounterLifetime::CurrentRequest);
    }
    fields.extend(own.map(|own| own.fields(&shared_part(row))).unwrap_or_default());
    SessionCensusEntry {
        activity: point.key.clone(),
        reference: reference.cloned(),
        scope: row.scope,
        idle: point.idle,
        title: match &point.key.request {
            Some(query) if point.key.is_a_query() => t!("view.case.who.query", id = &query.id),
            Some(request) => {
                t!("view.session_census.entry.request", session = &point.key.session.id, request = &request.id)
            }
            None => t!("view.session_census.entry.session", session = &point.key.session.id),
        },
        state: context.map_or_else(|| t!("view.session_census.state.unknown"), |context| lifecycle(context.lifecycle)),
        fields,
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
            (counters.cpu_ms, "cpu"),
            (counters.logical_reads, "logical_reads"),
            (counters.physical_reads, "physical_reads"),
            (counters.writes, "writes"),
        ]
        .into_iter()
        .zip(labels)
        .map(|((value, key), label)| {
            Field::number(&format!("{prefix}_{key}"), label, value.map(String::from).as_deref())
        }),
    );
    if matches!(lifetime, CounterLifetime::CurrentRequest)
        && let Some(value) = counters.page_server_reads
    {
        fields.push(Field::number(
            "request_page_server_reads",
            t!("view.session_census.field.request_page_server_reads"),
            Some(&value.to_string()),
        ));
    }
}

#[cfg(test)]
mod tests;
