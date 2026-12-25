//! Did a read end whose connection was lost? Another connection asks `pg_stat_activity` for the backend that ran it.
//!
//! Every login sees the process ID of every backend there: "the existence of a session and its general properties ... are
//! visible to all users" (https://www.postgresql.org/docs/current/monitoring-stats.html#MONITORING-STATS-VIEWS). So a
//! backend that isn't in the answer has ended, if the same server process answers.
use crate::iso_micros;
use culprit_model::Result;
use culprit_protocol::{
    CollectionStop,
    lost_read::{EndUnknown, ReadEnd, RecordedSession, RecordedSessions},
    text_query::{ArrayParameter, QueryRead, Row},
};
use serde::{Deserialize, Serialize};

/// Who one backend is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Backend {
    /// Used again after its backend has ended.
    pid: i32,
    /// Hidden from a login that isn't a member of the session's role.
    started: Option<String>,
    /// Names the server process: a restart, a standby and another node each have a time of their own.
    server_started: String,
}

fn backend(alias: &str) -> String {
    format!(
        "pg_catalog.jsonb_build_object('pid',{alias}.pid,'started',{},'server_started',{})",
        iso_micros(&format!("{alias}.backend_start")),
        iso_micros("pg_catalog.pg_postmaster_start_time()")
    )
}

/// One row about the session that runs it. It comes before the session's settings, so it has no operator that another
/// schema could replace.
pub fn identify() -> String {
    format!(
        "SELECT CAST({} AS pg_catalog.text) AS session \
         FROM pg_catalog.pg_stat_get_activity(pg_catalog.pg_backend_pid()) AS s",
        backend("s")
    )
}

/// `login_process` is the process ID that the login answered with. A pooler answers with one of its own and may run each
/// statement on another backend, so a session behind it has no name.
pub fn session(row: &Row, login_process: Option<i32>) -> Option<RecordedSession> {
    let backend: Backend = serde_json::from_str(&row.text("session")?).ok()?;
    let own = login_process == Some(backend.pid) && backend.started.is_some();
    own.then(|| serde_json::to_string(&backend).ok().and_then(RecordedSession::new)).flatten()
}

/// The lost backends and the one that asks come first, so the limit can only leave out others.
const MAX_ROWS: usize = 64;

/// What `pg_stat_activity` says about one backend.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeenBackend {
    backend: Backend,
    state: Option<String>,
    /// It asks this question.
    asks: bool,
    /// Its process ID is one of the lost ones. All others are Culprit's sessions of this login that do something here.
    lost: bool,
}

fn question() -> String {
    format!(
        "SELECT CAST(pg_catalog.jsonb_build_object('backend',{backend},'state',s.state,'asks',s.pid=me.pid,'lost',s.pid=ANY(lost.pids)) AS text) AS session
FROM pg_catalog.pg_stat_activity AS s
JOIN pg_catalog.pg_stat_activity AS me ON me.pid=pg_catalog.pg_backend_pid()
CROSS JOIN (SELECT CAST(CAST($1 AS text[]) AS int4[]) AS pids) AS lost
WHERE s.pid=me.pid OR s.pid=ANY(lost.pids)
 OR (s.usesysid=me.usesysid AND s.datid=me.datid AND s.application_name=me.application_name AND s.state NOT LIKE 'idle%')
ORDER BY s.pid=me.pid DESC,s.pid=ANY(lost.pids) DESC
LIMIT {MAX_ROWS}",
        backend = backend("s")
    )
}

/// Ask about everything that an operation may have left running. Nothing is sent if the record can't name it.
pub async fn ask(reader: &mut (impl QueryRead + ?Sized), sessions: &RecordedSessions) -> Result<ReadEnd> {
    let Some(lost) = lost_backends(sessions) else { return Ok(ReadEnd::Unknown(EndUnknown::Unnamed)) };
    let pids = ArrayParameter::Text(lost.iter().map(|backend| backend.pid.to_string()).collect());
    let rows = reader.query_array_rows(&question(), pids, MAX_ROWS).await?;
    Ok(answer(&lost, sessions.opening > 0, &seen_backends(&rows)?))
}

fn lost_backends(sessions: &RecordedSessions) -> Option<Vec<Backend>> {
    let lost = sessions.known.iter().map(|session| serde_json::from_str(session.as_str()).ok()).collect::<Option<_>>();
    lost.filter(|_| !sessions.unnamed)
}

fn seen_backends(rows: &[Row]) -> Result<Vec<SeenBackend>> {
    let seen = rows.iter().map(|row| serde_json::from_str(&row.text("session")?).ok()).collect::<Option<_>>();
    seen.ok_or_else(|| CollectionStop::InvalidPage.error())
}

fn answer(lost: &[Backend], opening: bool, seen: &[SeenBackend]) -> ReadEnd {
    let Some(me) = seen.iter().find(|row| row.asks) else { return ReadEnd::Unknown(EndUnknown::Hidden) };
    let mut ends = lost.iter().map(|lost| lost_backend(lost, &me.backend, seen)).collect::<Vec<_>>();
    if opening && seen.iter().any(|row| !row.asks && !row.lost) {
        // The connection was lost while it logged in, so nobody knows its backend. No read was sent on it: at worst a
        // login that isn't visible yet still runs.
        ends.push(ReadEnd::Running);
    }
    ReadEnd::of_all(&ends)
}

fn lost_backend(lost: &Backend, me: &Backend, seen: &[SeenBackend]) -> ReadEnd {
    if lost.server_started != me.server_started {
        return ReadEnd::Unknown(EndUnknown::OtherProcess);
    }
    let Some(row) = seen.iter().find(|row| row.backend.pid == lost.pid) else { return ReadEnd::Ended };
    match (&row.backend.started, row.state.as_deref()) {
        // The process ID is used again, so this row is about somebody else.
        (Some(started), _) if Some(started) != lost.started.as_ref() => ReadEnd::Unknown(EndUnknown::OtherProcess),
        // `track_activities` is off, or the row belongs to another login.
        (None, _) | (_, None | Some("disabled")) => ReadEnd::Unknown(EndUnknown::Hidden),
        (_, Some(state)) if state.starts_with("idle") => ReadEnd::Ended,
        _ => ReadEnd::Running,
    }
}

#[cfg(test)]
mod tests;
