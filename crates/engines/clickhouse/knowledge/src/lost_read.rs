//! Did a read end whose connection was lost? Another request asks `system.processes` for its statements.
//!
//! Culprit chooses the ID of each statement, and all statements of one HTTP session begin with the same one. The first
//! statement of a session says which server runs it. No other server runs the next ones, because they ask for a session
//! that exists (`session_check`). So a session without a statement in the answer has ended, if the same server answers: a
//! login always sees its own statements there. The ID of a statement is never used again, so this also holds after a
//! restart, and no clock has to prove one. `uptime()` doesn't follow the server's clock: after a correction the same
//! process seems to have started at another time.
use crate::reads::{Session, decode_response, parse_utc};
use culprit_model::Result;
use culprit_protocol::lost_read::{EndUnknown, ReadEnd, RecordedSession, RecordedSessions};
use serde::{Deserialize, Serialize};

const SECOND: i64 = 1_000_000;

/// Who one HTTP session is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpSession {
    /// How the ID of each of its statements begins.
    statements: String,
    login: String,
    /// Stored in the data directory, where only one process at a time can run.
    server: String,
    host: String,
    /// The server's own time when it answered.
    recorded_us: i64,
    uptime_s: u32,
}

impl HttpSession {
    /// Where the lost one ran is where this one runs now. A server with the same ID on another host is a copy, or the
    /// same data directory in a new container. The second one started after the lost session was written down.
    fn is_on_the_server_of(&self, lost: &Self) -> bool {
        // `uptime()` has whole seconds.
        let started_after_us = self.recorded_us - (i64::from(self.uptime_s) + 1) * SECOND;
        self.server == lost.server && (self.host == lost.host || started_after_us > lost.recorded_us)
    }
}

/// One row about the server that runs it.
pub const IDENTIFY: &str = "/* culprit */ SELECT toString(serverUUID()) AS server,hostName() AS host,currentUser() AS login,\
toString(now64(6,'UTC'),'UTC') AS observed_at,uptime() AS uptime_s";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityRow {
    server: String,
    host: String,
    login: String,
    observed_at: String,
    uptime_s: u32,
}

/// The name of the session that got this answer. `statements` is how the ID of each of its statements begins.
pub fn session(answer: &[u8], statements: &str) -> Result<Option<RecordedSession>> {
    Ok(name(decode_response(answer)?, statements))
}

fn name(rows: Vec<IdentityRow>, statements: &str) -> Option<RecordedSession> {
    let [row] = <[_; 1]>::try_from(rows).ok()?;
    let session = HttpSession {
        statements: statements.into(),
        login: row.login,
        server: row.server,
        host: row.host,
        recorded_us: parse_utc(&row.observed_at).ok()?.timestamp_micros(),
        uptime_s: row.uptime_s,
    };
    serde_json::to_string(&session).ok().and_then(RecordedSession::new)
}

fn recorded(session: &RecordedSession) -> Option<HttpSession> {
    serde_json::from_str(session.as_str()).ok()
}

/// Culprit's statements of this login that run on this server now. One more than anybody would expect, to see that the
/// answer isn't complete.
const STATEMENTS: &str = "/* culprit */ SELECT query_id FROM system.processes \
WHERE user=currentUser() AND match(query_id,{culprit_id_pattern:String}) LIMIT 257";
const MAX_STATEMENTS: usize = 256;

#[derive(Deserialize)]
struct StatementRow {
    query_id: String,
}

/// One question about everything that an operation may have left running.
pub struct Question {
    opening: bool,
    lost: Vec<HttpSession>,
}

impl Question {
    pub fn new(sessions: &RecordedSessions) -> std::result::Result<Self, EndUnknown> {
        let lost = sessions.known.iter().map(recorded).collect::<Option<Vec<_>>>();
        let lost = lost.filter(|_| !sessions.unnamed).ok_or(EndUnknown::Unnamed)?;
        Ok(Self { opening: sessions.opening > 0, lost })
    }

    /// The IDs of the statements that run now.
    pub async fn read(&self, session: &impl Session) -> Result<Vec<String>> {
        let rows: Vec<StatementRow> = session.rows(STATEMENTS, vec![]).await?;
        Ok(rows.into_iter().map(|row| row.query_id).collect())
    }

    /// `me` is the session that read these.
    pub fn answer(&self, me: Option<&RecordedSession>, running: &[String]) -> ReadEnd {
        let of = |session: &HttpSession| running.iter().any(|id| id.starts_with(&session.statements));
        let complete = running.len() <= MAX_STATEMENTS;
        let Some(me) = me.and_then(recorded).filter(|me| complete && of(me)) else {
            return ReadEnd::Unknown(EndUnknown::Hidden);
        };
        let end = |lost: &HttpSession| {
            if !me.is_on_the_server_of(lost) {
                ReadEnd::Unknown(EndUnknown::OtherProcess)
            } else if of(lost) {
                ReadEnd::Running
            } else if lost.login == me.login {
                ReadEnd::Ended
            } else {
                ReadEnd::Unknown(EndUnknown::Hidden)
            }
        };
        let mut ends = self.lost.iter().map(end).collect::<Vec<_>>();
        let named = |id: &String| self.lost.iter().chain([&me]).any(|session| id.starts_with(&session.statements));
        if self.opening && !running.iter().all(named) {
            // The answer to the first statement was lost, so nobody knows its server. It reads no table.
            ends.push(ReadEnd::Running);
        }
        ReadEnd::of_all(&ends)
    }
}

#[cfg(test)]
mod tests;
