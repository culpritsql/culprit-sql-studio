//! Did a read end whose connection was lost? Another connection asks the process list for it by its connection ID.
//!
//! A connection ID isn't used again while the server process lives, so one that isn't in the answer has ended if the
//! same process answers and the login would have seen it. A login without the PROCESS privilege sees its own user's
//! connections only (https://dev.mysql.com/doc/refman/8.4/en/information-schema-processlist-table.html).
//!
//! A restart ends every connection. It's proven if the same server answers with a process that started after the
//! connection was written down. This compares the new start with the server's own time then, and never two starts: a
//! start is calculated from the uptime, in whole seconds.
use crate::{
    instance::decode_process_started,
    reads::{Flavor, NativeEvidenceRow, member_expression, row_flag, row_integer, row_text, session::Value},
};
use culprit_model::Result;
use culprit_protocol::lost_read::{
    EndUnknown, EndsAtLimit, ReadEnd, RecordedSession, RecordedSessions, StatementKind, StatementLimit,
};
use serde::{Deserialize, Serialize};

/// Who one connection is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Connection {
    id: u64,
    login: String,
    server: ServerProcess,
    /// The server's own time when it answered.
    recorded_second: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerProcess {
    host: String,
    port: u64,
    /// Names the server over a restart, and only one process at a time can be that server. On MySQL it's stored in the
    /// data directory. Aurora has none: its instances share one storage, and nothing documents that each has an ID of its
    /// own, so after a failover another instance could look like this one after a restart. MariaDB has one since its August 2024 releases, made from the network card and the port. So there a
    /// container that gets another network card is another server.
    member: Option<String>,
    started_second: u64,
}

/// How far a time in whole seconds can be off.
const ROUNDING_SECONDS: u64 = 1;

enum ProcessSince {
    /// The process ran already when the connection was written down.
    Same,
    /// The process that ran the read is gone, and its connections with it.
    Replaced,
    Unknown,
}

fn process_since(lost: &Connection, me: &Connection) -> ProcessSince {
    let (old, new) = (&lost.server, &me.server);
    let same_place = old.host == new.host && old.port == new.port;
    match (&old.member, &new.member) {
        (Some(was), Some(is)) if was == is => {
            if new.started_second > lost.recorded_second + ROUNDING_SECONDS {
                ProcessSince::Replaced
            } else if same_place {
                ProcessSince::Same
            } else {
                // A copy of the data directory runs somewhere else.
                ProcessSince::Unknown
            }
        }
        // Without a name of its own, only its start can tell the process from another one.
        (None, None) if same_place && old.started_second.abs_diff(new.started_second) <= ROUNDING_SECONDS => {
            ProcessSince::Same
        }
        _ => ProcessSince::Unknown,
    }
}

/// Any setting of Aurora's own is reason enough. Its function `AURORA_VERSION()` would be an error on every other server.
const MYSQL_SERVER: &str = "IF(EXISTS(SELECT 1 FROM performance_schema.global_variables \
     WHERE VARIABLE_NAME LIKE 'aurora%'),NULL,@@GLOBAL.server_uuid)";

/// One row about the connection that runs it. It comes after the session's settings, so the limit is the one that they
/// left behind.
pub fn identify(flavor: Flavor, version: &str) -> String {
    let (status, member, limit) = match flavor {
        Flavor::Mysql => ("performance_schema.global_status", MYSQL_SERVER, "@@SESSION.max_execution_time"),
        Flavor::Mariadb => (
            "information_schema.GLOBAL_STATUS",
            member_expression(flavor, version),
            "CAST(@@SESSION.max_statement_time*1000 AS UNSIGNED)",
        ),
    };
    format!(
        "SELECT CONNECTION_ID() AS connection_id,CURRENT_USER() AS login,@@hostname AS host,@@GLOBAL.port AS port,
 {member} AS member,UNIX_TIMESTAMP() AS observed_second,CAST(VARIABLE_VALUE AS UNSIGNED) AS uptime,
 {limit} AS limit_ms,@@SESSION.net_write_timeout AS sending_seconds
FROM {status} WHERE VARIABLE_NAME='Uptime'"
    )
}

/// What the server ends at its limit, measured on MySQL 8.4 and MariaDB 11.8. MySQL has one for `SELECT` only
/// (https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html#sysvar_max_execution_time). On neither does it
/// end a statement that is still being prepared, or one that sends rows to a client that no longer reads.
/// `net_write_timeout` does the latter.
fn limit(row: &impl NativeEvidenceRow, flavor: Flavor, id: u64) -> Result<StatementLimit> {
    Ok(StatementLimit {
        session: id,
        ends: match flavor {
            Flavor::Mysql => EndsAtLimit::Select,
            Flavor::Mariadb => EndsAtLimit::Running,
        },
        statement_ms: row_integer(row, "limit_ms")?,
        sending_ms: row_integer(row, "sending_seconds")?.saturating_mul(1_000),
    })
}

/// What kind of statement runs when this is sent as text, or when it's executed after it was prepared.
pub fn kind(sql: &str) -> StatementKind {
    const SELECT: &str = "SELECT";
    let sql = sql.trim_start();
    let starts = sql.get(..SELECT.len()).is_some_and(|word| word.eq_ignore_ascii_case(SELECT));
    if starts && sql[SELECT.len()..].starts_with(char::is_whitespace) {
        StatementKind::Select
    } else {
        StatementKind::Other
    }
}

/// `login_id` is the connection ID that the login answered with, 32 bits of it. A proxy answers with one of its own and
/// may run each statement on another connection, so a connection behind it has no name.
pub fn session(rows: &[impl NativeEvidenceRow], login_id: u32, flavor: Flavor) -> Option<RecordedSession> {
    let [row] = rows else { return None };
    let connection = connection(row).ok().filter(|connection| connection.id as u32 == login_id)?;
    let name = serde_json::to_string(&connection).ok().and_then(RecordedSession::new)?;
    Some(name.with_limit(limit(row, flavor, connection.id).ok()))
}

fn connection(row: &impl NativeEvidenceRow) -> Result<Connection> {
    Ok(Connection {
        id: row_integer(row, "connection_id")?,
        login: row_text(row, "login")?,
        server: ServerProcess {
            host: row_text(row, "host")?,
            port: row_integer(row, "port")?,
            member: row.native_text("member")?,
            started_second: decode_process_started(row)?,
        },
        recorded_second: row_integer(row, "observed_second")?,
    })
}

fn recorded(session: &RecordedSession) -> Option<Connection> {
    serde_json::from_str(session.as_str()).ok()
}

/// The lost connections and the one that asks come first, so the limit can only leave out others.
const MAX_ROWS: usize = 64;

struct SeenConnection {
    id: u64,
    idle: bool,
    asks: bool,
    lost: bool,
}

/// One question about everything that an operation may have left running.
pub struct Question {
    opening: bool,
    lost: Vec<Connection>,
}

impl Question {
    pub fn new(sessions: &RecordedSessions) -> std::result::Result<Self, EndUnknown> {
        let lost = sessions.known.iter().map(recorded).collect::<Option<Vec<_>>>();
        let lost = lost.filter(|_| !sessions.unnamed).ok_or(EndUnknown::Unnamed)?;
        Ok(Self { opening: sessions.lost_a_login(), lost })
    }

    /// The statement, its parameters and its row limit. All rows but the lost ones are statements of Culprit that this
    /// user runs, or connections of this user that don't say what they do.
    pub fn read(&self) -> (String, Vec<Value>, usize) {
        let asked = ["?"; RecordedSessions::MAX].join(",");
        let sql = format!(
            "SELECT ID AS connection_id,COMMAND='Sleep' AS idle,ID=CONNECTION_ID() AS asks,ID IN({asked}) AS lost,
 (LEFT(USER(),CHAR_LENGTH(USER)+1)=CONCAT(USER,'@') AND COMMAND<>'Sleep'
  AND (INFO IS NULL OR INFO LIKE '%/* culprit */%')) AS ours
FROM information_schema.PROCESSLIST HAVING asks OR lost OR ours ORDER BY asks DESC,lost DESC LIMIT {MAX_ROWS}"
        );
        let ids = self.lost.iter().map(|lost| lost.id).chain(std::iter::repeat(0)).take(RecordedSessions::MAX);
        (sql, ids.map(Value::UInt).collect(), MAX_ROWS)
    }

    /// `me` is the connection that read these rows.
    pub fn answer(&self, me: Option<&RecordedSession>, rows: &[impl NativeEvidenceRow]) -> Result<ReadEnd> {
        let seen = rows
            .iter()
            .map(|row| {
                Ok(SeenConnection {
                    id: row_integer(row, "connection_id")?,
                    idle: row_flag(row, "idle")?,
                    asks: row_flag(row, "asks")?,
                    lost: row_flag(row, "lost")?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let visible = seen.iter().any(|row| row.asks);
        let Some(me) = me.and_then(recorded).filter(|_| visible) else {
            return Ok(ReadEnd::Unknown(EndUnknown::Hidden));
        };
        let mut ends = self.lost.iter().map(|lost| lost_connection(lost, &me, &seen)).collect::<Vec<_>>();
        if self.opening && seen.iter().any(|row| !row.asks && !row.lost) {
            // The connection was lost while it logged in, so nobody knows its ID. No read was sent on it: at worst a
            // login that isn't visible yet still runs.
            ends.push(ReadEnd::Running);
        }
        Ok(ReadEnd::of_all(&ends))
    }
}

fn lost_connection(lost: &Connection, me: &Connection, seen: &[SeenConnection]) -> ReadEnd {
    match process_since(lost, me) {
        ProcessSince::Same => {}
        ProcessSince::Replaced => return ReadEnd::Ended,
        ProcessSince::Unknown => return ReadEnd::Unknown(EndUnknown::OtherProcess),
    }
    match seen.iter().find(|row| row.id == lost.id) {
        Some(row) if row.idle => ReadEnd::Ended,
        Some(_) => ReadEnd::Running,
        None if lost.login == me.login => ReadEnd::Ended,
        None => ReadEnd::Unknown(EndUnknown::Hidden),
    }
}

#[cfg(test)]
mod tests;
