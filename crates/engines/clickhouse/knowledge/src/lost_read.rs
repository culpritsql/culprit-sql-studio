//! Did a read end whose connection was lost? Another request asks `system.processes` for its statements.
//!
//! Culprit chooses the ID of each statement, and all statements of one HTTP session begin with the same one. The first
//! statement of a session says which server runs it. No other server runs the next ones, because they ask for a session
//! that exists (`session_check`). So a session without a statement in the answer has ended, if the same server process
//! answers: a login always sees its own statements there.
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
    server: ServerProcess,
}

/// A server keeps its ID when it starts again, and `uptime()` has whole seconds. So the start is known to a second.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerProcess {
    id: String,
    started_after_us: i64,
    started_before_us: i64,
}

impl ServerProcess {
    fn is(&self, other: &Self) -> bool {
        self.id == other.id
            && self.started_after_us <= other.started_before_us
            && other.started_after_us <= self.started_before_us
    }
}

/// One row about the server that runs it.
pub const IDENTIFY: &str = "/* culprit */ SELECT toString(serverUUID()) AS server,currentUser() AS login,\
toString(now64(6,'UTC'),'UTC') AS observed_at,uptime() AS uptime_s";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityRow {
    server: String,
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
    let started_before_us = parse_utc(&row.observed_at).ok()?.timestamp_micros() - i64::from(row.uptime_s) * SECOND;
    let session = HttpSession {
        statements: statements.into(),
        login: row.login,
        server: ServerProcess { id: row.server, started_after_us: started_before_us - SECOND, started_before_us },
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
            if !lost.server.is(&me.server) {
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
