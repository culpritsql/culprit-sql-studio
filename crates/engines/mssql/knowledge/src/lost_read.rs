//! Did a read end whose connection was lost? A second connection asks `sys.dm_exec_sessions` for the lost session.
//!
//! A session that isn't in the answer has ended only if the answer would have shown it. That takes two things: the same
//! server process has to answer, and the login has to see other sessions. The permission functions don't prove the
//! second one (https://learn.microsoft.com/en-us/answers/questions/94536), so the question includes a control session of
//! the same login, and an answer without it proves nothing.
use crate::{
    local_source::process::ProcessEpoch,
    row::{NativeRow, boolean, database_writable_field, integer, invalid_data, optional_text, text},
    sql_parameter::SqlParameter,
};
use culprit_model::Result;
use culprit_protocol::lost_read::{EndUnknown, ReadEnd, RecordedSession, RecordedSessions};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

/// A session's own answer to who it is, read in the batch that sets it up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionIdentity {
    session_id: i64,
    /// A session ID is used again after its session ends. Together with the login time it names one session.
    login_time: String,
    server: Option<String>,
    /// The server's name is the name of one instance, with one process at a time.
    single_instance: bool,
    database: String,
    /// Documented for Hyperscale only, and NULL everywhere else.
    replica: Option<String>,
    /// Hidden from a login without server-wide rights when the database is in an elastic pool.
    process: Option<String>,
    read_write: Option<bool>,
}

/// Follows the session's settings in the same batch. A login that can't read this keeps its connection: the session then
/// has no identity, and a read that is lost on it needs a person to confirm its end.
pub static IDENTIFY: LazyLock<String> = LazyLock::new(|| {
    format!(
        r#"{process_read}
BEGIN TRY
 SELECT /* culprit */ s.session_id,CONVERT(varchar(33),s.login_time,126) AS login_time,
  CONVERT(nvarchar(128),SERVERPROPERTY('ServerName')) AS server_name,
  CAST(CASE WHEN CONVERT(int,SERVERPROPERTY('EngineEdition')) BETWEEN 1 AND 4 THEN 1 ELSE 0 END AS bit) AS single_instance,
  DB_NAME() AS database_name,{replica} AS replica_id,
  CONVERT(varchar(16),DATABASEPROPERTYEX(DB_NAME(),'Updateability')) AS database_access,{process}
 FROM sys.dm_exec_sessions AS s WHERE s.session_id=@@SPID OPTION(MAXDOP 1);
END TRY
BEGIN CATCH
 IF ERROR_NUMBER() NOT IN(229,297,300) THROW;
END CATCH;"#,
        process_read = crate::local_source::process::SESSION_READ,
        process = crate::local_source::process::COLUMNS,
        replica = crate::replica::ID_EXPRESSION,
    )
});

impl SessionIdentity {
    pub fn decode(row: &NativeRow) -> Result<Self> {
        Ok(Self {
            session_id: integer(row, "session_id")?,
            login_time: text(row, "login_time")?,
            server: optional_text(row, "server_name")?,
            single_instance: boolean(row, "single_instance")?,
            database: text(row, "database_name")?,
            replica: crate::replica::id(row, "replica_id")?,
            process: ProcessEpoch::decode(row)?.map(|epoch| epoch.key()).transpose()?,
            read_write: database_writable_field(row, "database_access")?,
        })
    }
    pub fn record(&self) -> Option<RecordedSession> {
        serde_json::to_string(self).ok().and_then(RecordedSession::new)
    }
    fn recorded(session: &RecordedSession) -> Option<Self> {
        serde_json::from_str(session.as_str()).ok()
    }
    fn is(&self, seen: &SeenSession) -> bool {
        self.session_id == seen.session_id && self.login_time == seen.login_time
    }
}

/// Culprit's own sessions in this database that do something, and the ones it asks for by name.
const MAX_ROWS: usize = 64;
/// One more than a record holds, for the control session.
const ASKED: usize = RecordedSessions::MAX + 1;

static SESSIONS: LazyLock<String> = LazyLock::new(|| {
    let asked = (0..ASKED).map(|pair| format!("(@P{},@P{})", 2 * pair + 1, 2 * pair + 2)).collect::<Vec<_>>().join(",");
    format!(
        r#"SELECT /* culprit */ TOP({MAX_ROWS}) s.session_id,CONVERT(varchar(33),s.login_time,126) AS login_time,
 CAST(CASE WHEN LOWER(s.status)='sleeping' THEN 0 ELSE 1 END AS bit) AS active,
 CAST(CASE WHEN asked.session_id IS NULL THEN 0 ELSE 1 END AS bit) AS asked
FROM sys.dm_exec_sessions AS s
JOIN sys.dm_exec_sessions AS me ON me.session_id=@@SPID
LEFT JOIN (VALUES{asked}) AS asked(session_id,login_time)
 ON asked.session_id=s.session_id AND asked.login_time=CONVERT(varchar(33),s.login_time,126)
WHERE asked.session_id IS NOT NULL OR (LOWER(s.status)<>'sleeping' AND s.session_id<>@@SPID AND s.database_id=me.database_id
 AND s.login_name=me.login_name AND s.program_name=me.program_name AND ISNULL(s.host_name,N'')=ISNULL(me.host_name,N''))
OPTION(MAXDOP 1)"#
    )
});

struct SeenSession {
    session_id: i64,
    login_time: String,
    active: bool,
    asked: bool,
}

/// One question about everything that an operation may have left running.
pub struct Question {
    opening: bool,
    lost: Vec<SessionIdentity>,
}

impl Question {
    pub fn new(sessions: &RecordedSessions) -> std::result::Result<Self, EndUnknown> {
        let lost = sessions.known.iter().map(SessionIdentity::recorded).collect::<Option<Vec<_>>>();
        match lost {
            Some(lost) if !sessions.unnamed && lost.len() < ASKED => Ok(Self { opening: sessions.opening > 0, lost }),
            _ => Err(EndUnknown::Unnamed),
        }
    }

    /// The statement, its parameters and its row limit.
    pub fn read(&self, control: &SessionIdentity) -> (&'static str, Vec<SqlParameter>, usize) {
        let mut parameters = Vec::with_capacity(2 * ASKED);
        for session in self.lost.iter().chain([control]) {
            parameters.push(SqlParameter::Integer(session.session_id));
            parameters.push(SqlParameter::Text(session.login_time.clone()));
        }
        while parameters.len() < 2 * ASKED {
            parameters.push(SqlParameter::Integer(0));
            parameters.push(SqlParameter::Text(String::new()));
        }
        (&SESSIONS, parameters, MAX_ROWS)
    }

    /// `probe` is the session that read these rows, and `control` was open next to it.
    pub fn answer(&self, probe: &SessionIdentity, control: &SessionIdentity, rows: &[NativeRow]) -> Result<ReadEnd> {
        let seen = rows
            .iter()
            .map(|row| {
                Ok(SeenSession {
                    session_id: integer(row, "session_id")?,
                    login_time: text(row, "login_time")?,
                    active: boolean(row, "active")?,
                    asked: boolean(row, "asked")?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if seen.len() > MAX_ROWS {
            return Err(invalid_data());
        }
        // A full answer may have left one out.
        let visible = seen.len() < MAX_ROWS && seen.iter().any(|row| control.is(row));
        let mut answers = self.lost.iter().map(|lost| lost_session(lost, probe, visible, &seen)).collect::<Vec<_>>();
        if self.opening {
            answers.push(lost_login(visible, control, &seen));
        }
        let unknown = answers.iter().find(|answer| matches!(answer, ReadEnd::Unknown(_)));
        Ok(answers.iter().find(|answer| **answer == ReadEnd::Running).or(unknown).copied().unwrap_or(ReadEnd::Ended))
    }
}

fn lost_session(lost: &SessionIdentity, probe: &SessionIdentity, visible: bool, seen: &[SeenSession]) -> ReadEnd {
    match process_since(lost, probe) {
        ProcessSince::Replaced => ReadEnd::Ended,
        ProcessSince::Unknown => ReadEnd::Unknown(EndUnknown::OtherProcess),
        ProcessSince::Same if !visible => ReadEnd::Unknown(EndUnknown::Hidden),
        ProcessSince::Same if seen.iter().any(|row| lost.is(row) && row.active) => ReadEnd::Running,
        ProcessSince::Same => ReadEnd::Ended,
    }
}

/// The connection was lost while it logged in or set itself up, so nobody knows its session. This is weaker than the rule
/// for a session with a name: a login that is still in progress isn't visible yet, and another replica may run it. No read
/// was sent, so at worst one login or one `SET` batch still runs.
fn lost_login(visible: bool, control: &SessionIdentity, seen: &[SeenSession]) -> ReadEnd {
    if !visible {
        ReadEnd::Unknown(EndUnknown::Hidden)
    } else if seen.iter().any(|row| row.active && !row.asked && !control.is(row)) {
        ReadEnd::Running
    } else {
        ReadEnd::Ended
    }
}

enum ProcessSince {
    Same,
    /// The process that ran the read is gone, and its sessions with it.
    Replaced,
    Unknown,
}

fn process_since(lost: &SessionIdentity, probe: &SessionIdentity) -> ProcessSince {
    if lost.server != probe.server || lost.database != probe.database {
        return ProcessSince::Unknown;
    }
    let same = |lost: &Option<String>, probe: &Option<String>| lost.as_ref().zip(probe.as_ref()).map(|(a, b)| a == b);
    let replica = same(&lost.replica, &probe.replica);
    match (replica, same(&lost.process, &probe.process)) {
        (Some(true) | None, Some(true)) | (Some(true), None) => ProcessSince::Same,
        // The same member with another start: it was restarted after the session logged in.
        (Some(true), Some(false)) => ProcessSince::Replaced,
        (None, Some(false)) if lost.single_instance && probe.single_instance => ProcessSince::Replaced,
        // Two members that are both the read-write replica: the database moved from one to the other in between. "If your
        // database has a long-running query, this query is interrupted during a reconfiguration and needs to be
        // restarted." https://learn.microsoft.com/en-us/azure/azure-sql/database/planned-maintenance
        // A read-only replica may still be there with the read on it.
        (Some(false), None | Some(false)) | (None, Some(false))
            if lost.read_write == Some(true) && probe.read_write == Some(true) =>
        {
            ProcessSince::Replaced
        }
        _ => ProcessSince::Unknown,
    }
}

#[cfg(test)]
mod tests;
