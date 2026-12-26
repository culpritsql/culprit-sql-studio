//! Did a read end whose connection was lost? Another connection asks `pg_stat_activity` for the backend that ran it.
//!
//! Every login sees the process ID of every backend there: "the existence of a session and its general properties ... are
//! visible to all users" (https://www.postgresql.org/docs/current/monitoring-stats.html#MONITORING-STATS-VIEWS). So a
//! backend that isn't in the answer has ended, if the same server process answers. A restart ends every backend. It's
//! proven if the same server answers with a process that started after the backend was written down.
use crate::iso_micros;
use culprit_model::Result;
use culprit_protocol::{
    CollectionStop,
    lost_read::{EndUnknown, EndsAtLimit, ReadEnd, RecordedSession, RecordedSessions, StatementLimit},
    text_query::{ArrayParameter, QueryRead, Row},
};
use serde::{Deserialize, Serialize};

/// How long the server goes on sending to a client that doesn't take anything. MySQL and MariaDB have the same default.
const SENDING_MS: u32 = 60_000;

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

/// A backend as it's written down before its first read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedBackend {
    backend: Backend,
    /// The server's own time then.
    recorded_at: String,
    /// Names the server over a restart. Only one process at a time can be that server. `None` if nothing names it.
    server: Option<String>,
}

fn backend(alias: &str) -> String {
    format!(
        "pg_catalog.jsonb_build_object('pid',{alias}.pid,'started',{},'server_started',{})",
        iso_micros(&format!("{alias}.backend_start")),
        iso_micros("pg_catalog.pg_postmaster_start_time()")
    )
}

/// One row about the session that runs it. `server` is the expression that names the server over a restart, as text. A
/// server that refuses it is asked without one. An interactive session runs this with the search path of its database, so
/// it has no operator that another schema could replace.
///
/// `statement_timeout` doesn't always end a statement that sends rows to a client that no longer reads: PostgreSQL 15 and
/// YugabyteDB 2026.1 still showed one as active long after it. `tcp_user_timeout` closes that connection, and the
/// statement ends with it. The server's own value stays if it has one. What `set_config` answers is read from the socket,
/// so it's zero where the system has no such limit. PostgreSQL before 12 doesn't know the setting.
/// https://www.postgresql.org/docs/current/runtime-config-connection.html#GUC-TCP-USER-TIMEOUT
pub fn identify(server: Option<&str>) -> String {
    let sending = "pg_catalog.current_setting('tcp_user_timeout', true)";
    format!(
        "SELECT CAST(pg_catalog.jsonb_build_object('backend',{},'recorded_at',{},'server',{}) AS pg_catalog.text) AS session, \
         pg_catalog.current_setting('statement_timeout') AS statement_timeout, \
         CASE WHEN pg_catalog.texteq({sending},'0') THEN pg_catalog.set_config('tcp_user_timeout','{SENDING_MS}',false) \
         ELSE {sending} END AS sending_timeout \
         FROM pg_catalog.pg_stat_get_activity(pg_catalog.pg_backend_pid()) AS s",
        backend("s"),
        iso_micros("pg_catalog.clock_timestamp()"),
        server.unwrap_or("NULL"),
    )
}

/// `login_process` is the process ID that the login answered with. A pooler answers with one of its own and may run each
/// statement on another backend, so a session behind it has no name.
pub fn session(row: &Row, login_process: Option<i32>) -> Option<RecordedSession> {
    let recorded: RecordedBackend = serde_json::from_str(&row.text("session")?).ok()?;
    let own = login_process == Some(recorded.backend.pid) && recorded.backend.started.is_some();
    let name = own.then(|| serde_json::to_string(&recorded).ok().and_then(RecordedSession::new)).flatten()?;
    let limit = || {
        Some(StatementLimit {
            session: recorded.backend.pid.try_into().ok()?,
            // Measured on both servers: it also ends a statement that computes or waits for a lock.
            // https://www.postgresql.org/docs/current/runtime-config-client.html
            ends: EndsAtLimit::All,
            statement_ms: milliseconds(&row.text("statement_timeout")?)?,
            // Without a limit for the sending, a statement could stay for as long as its client's system answers.
            sending_ms: row.text("sending_timeout")?.parse().ok().filter(|milliseconds| *milliseconds > 0)?,
        })
    };
    Some(name.with_limit(limit()))
}

/// A time as `SHOW` writes it: in the largest unit without a remainder, and zero without a unit.
fn milliseconds(setting: &str) -> Option<u64> {
    let (number, unit) = setting.split_at(setting.find(|digit: char| !digit.is_ascii_digit()).unwrap_or(setting.len()));
    let number = number.parse::<u64>().ok()?;
    let unit = match unit {
        "" if number == 0 => 0,
        "ms" => 1,
        "s" => 1_000,
        "min" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    number.checked_mul(unit)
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

/// Ask about everything that an operation may have left running. Nothing is sent if the record can't name it. `server` is
/// the same expression as in `identify`. It's only asked for if another process answers than the one that ran the read.
pub async fn ask(reader: &mut (impl QueryRead + ?Sized), sessions: &RecordedSessions, server: &str) -> Result<ReadEnd> {
    let Some(lost) = lost_backends(sessions) else { return Ok(ReadEnd::Unknown(EndUnknown::Unnamed)) };
    let pids = ArrayParameter::Text(lost.iter().map(|lost| lost.backend.pid.to_string()).collect());
    let seen = seen_backends(&reader.query_array_rows(&question(), pids, MAX_ROWS).await?)?;
    let Some(me) = seen.iter().find(|row| row.asks) else { return Ok(ReadEnd::Unknown(EndUnknown::Hidden)) };
    let another =
        lost.iter().any(|lost| lost.server.is_some() && lost.backend.server_started != me.backend.server_started);
    let server = if another { this_server(reader, server).await? } else { None };
    Ok(answer(&lost, sessions.lost_a_login(), &me.backend, server.as_deref(), &seen))
}

/// `None` if the server refuses to say who it is.
async fn this_server(reader: &mut (impl QueryRead + ?Sized), server: &str) -> Result<Option<String>> {
    match reader.query(&format!("SELECT {server} AS server"), 1).await {
        Ok(rows) => Ok(rows.first().and_then(|row| row.text("server"))),
        Err(error) if error.diagnostic().is_some_and(|diagnostic| diagnostic.native_code().is_some()) => Ok(None),
        Err(error) => Err(error),
    }
}

fn lost_backends(sessions: &RecordedSessions) -> Option<Vec<RecordedBackend>> {
    let lost = sessions.known.iter().map(|session| serde_json::from_str(session.as_str()).ok()).collect::<Option<_>>();
    lost.filter(|_| !sessions.unnamed)
}

fn seen_backends(rows: &[Row]) -> Result<Vec<SeenBackend>> {
    let seen = rows.iter().map(|row| serde_json::from_str(&row.text("session")?).ok()).collect::<Option<_>>();
    seen.ok_or_else(|| CollectionStop::InvalidPage.error())
}

/// `me` is the backend that asked, and `server` names its server.
fn answer(
    lost: &[RecordedBackend],
    opening: bool,
    me: &Backend,
    server: Option<&str>,
    seen: &[SeenBackend],
) -> ReadEnd {
    let mut ends = lost.iter().map(|lost| lost_backend(lost, me, server, seen)).collect::<Vec<_>>();
    if opening && seen.iter().any(|row| !row.asks && !row.lost) {
        // The connection was lost while it logged in, so nobody knows its backend. No read was sent on it: at worst a
        // login that isn't visible yet still runs.
        ends.push(ReadEnd::Running);
    }
    ReadEnd::of_all(&ends)
}

fn lost_backend(lost: &RecordedBackend, me: &Backend, server: Option<&str>, seen: &[SeenBackend]) -> ReadEnd {
    if lost.backend.server_started != me.server_started {
        let same_server = lost.server.as_deref().is_some_and(|lost| server == Some(lost));
        // Both times are UTC text of the same length. A copy of the server that already ran back then proves nothing.
        return if same_server && me.server_started > lost.recorded_at {
            ReadEnd::Ended
        } else {
            ReadEnd::Unknown(EndUnknown::OtherProcess)
        };
    }
    let Some(row) = seen.iter().find(|row| row.backend.pid == lost.backend.pid) else { return ReadEnd::Ended };
    match (&row.backend.started, row.state.as_deref()) {
        // The process ID is used again, so the backend that had it before is gone.
        (Some(started), _) if Some(started) != lost.backend.started.as_ref() => ReadEnd::Ended,
        // `track_activities` is off, or the row belongs to another login.
        (None, _) | (_, None | Some("disabled")) => ReadEnd::Unknown(EndUnknown::Hidden),
        (_, Some(state)) if state.starts_with("idle") => ReadEnd::Ended,
        _ => ReadEnd::Running,
    }
}

#[cfg(test)]
mod tests;
