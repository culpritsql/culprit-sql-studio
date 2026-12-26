//! A read whose end nobody confirmed, and what its server says about it afterwards.
use culprit_model::Result;
use serde::{Deserialize, Serialize};
use std::{any::Any, sync::Arc, time::Duration};

/// Which statements a server ends at its own time limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EndsAtLimit {
    /// Each one that is sent under the limit.
    All,
    /// Each one that runs, but not one that is still being prepared.
    Running,
    /// A `SELECT` that runs.
    Select,
}

impl EndsAtLimit {
    fn covers(self, kind: StatementKind) -> bool {
        match self {
            Self::All => kind != StatementKind::Unlimited,
            Self::Running => !matches!(kind, StatementKind::Unlimited | StatementKind::Prepare),
            Self::Select => kind == StatementKind::Select,
        }
    }
}

/// The time limit of one session. The server read it back in that session, so it doesn't only say what Culprit asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatementLimit {
    /// The ID of the session that read it back, which the login was answered with as well.
    pub session: u64,
    pub ends: EndsAtLimit,
    /// Zero is no limit.
    pub statement_ms: u64,
    /// How much longer the server goes on sending to a client that no longer reads.
    pub sending_ms: u64,
}

impl StatementLimit {
    fn longest(self) -> Option<Duration> {
        let longest = Duration::from_millis(self.statement_ms.saturating_add(self.sending_ms));
        (self.statement_ms > 0).then_some(longest)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatementKind {
    Select,
    /// The statement is only prepared.
    Prepare,
    /// The session's limit is lifted or replaced for it, so what the server confirmed says nothing about it.
    Unlimited,
    #[default]
    Other,
}

/// Who one native session is, in the words of its engine. Only that engine's provider reads them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedSession {
    name: String,
    /// `None` if the server didn't confirm a limit.
    limit: Option<StatementLimit>,
    /// The statement that is sent next or was sent last, or an earlier one that the limit treats the same way.
    sends: StatementKind,
}

impl RecordedSession {
    const MAX_BYTES: usize = 1024;

    pub fn new(name: String) -> Option<Self> {
        Some(Self { name, limit: None, sends: StatementKind::default() }).filter(Self::is_valid)
    }
    pub fn with_limit(self, limit: Option<StatementLimit>) -> Self {
        Self { limit, ..self }
    }
    pub fn limit(&self) -> Option<StatementLimit> {
        self.limit
    }
    pub fn as_str(&self) -> &str {
        &self.name
    }
    fn is_valid(&self) -> bool {
        !self.name.is_empty() && self.name.len() <= Self::MAX_BYTES
    }
    /// How long the server may take until it has ended the last statement by itself. `None` if nobody can say so.
    fn longest_statement(&self) -> Option<Duration> {
        self.limit.filter(|limit| limit.ends.covers(self.sends))?.longest()
    }
}

/// Every session that one operation may have read on. Each is written down before its first read.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedSessions {
    /// Connections that may still be logging in or be set up. No read was sent on them.
    pub opening: u32,
    /// Connections that never finished their login, so nothing at all was sent on them.
    pub logins: u32,
    pub known: Vec<RecordedSession>,
    /// Some session has no name here: its engine doesn't give one, or the list was full.
    pub unnamed: bool,
}

impl RecordedSessions {
    pub const MAX: usize = 16;

    /// For an operation that doesn't write its sessions down.
    pub fn unnamed() -> Self {
        Self { unnamed: true, ..Self::default() }
    }
    pub fn is_valid(&self) -> bool {
        self.known.len() <= Self::MAX && self.known.iter().all(RecordedSession::is_valid)
    }
    pub fn names(&self, session: &RecordedSession) -> bool {
        self.known.iter().any(|known| known.name == session.name)
    }
    pub fn add(&mut self, session: Option<RecordedSession>) {
        match session {
            Some(session) if self.names(&session) => {}
            Some(session) if self.known.len() < Self::MAX => self.known.push(session),
            _ => self.unnamed = true,
        }
    }
    pub fn extend(&mut self, other: Self) {
        self.opening = self.opening.saturating_add(other.opening);
        self.logins = self.logins.saturating_add(other.logins);
        self.unnamed |= other.unnamed;
        other.known.into_iter().for_each(|session| self.add(Some(session)));
    }
    /// Whether a connection was lost before its login ended. Its session may be on the server and has no name here.
    pub fn lost_a_login(&self) -> bool {
        self.opening > 0 || self.logins > 0
    }
    /// Whether both name the same statements. A login that never ended sent none.
    pub fn same_statements(&self, other: &Self) -> bool {
        (self.opening, self.unnamed, &self.known) == (other.opening, other.unnamed, &other.known)
    }
    /// Whether the next statement of this session changes what the record has to say before it is sent.
    pub fn send(&mut self, session: &RecordedSession, kind: StatementKind) -> bool {
        let matters = |known: &&mut RecordedSession| {
            known.name == session.name
                && known.limit.is_some_and(|limit| limit.ends.covers(kind) != limit.ends.covers(known.sends))
        };
        self.known.iter_mut().find(matters).map(|known| known.sends = kind).is_some()
    }

    /// How long the server may take until it has ended all of these statements by itself. `None` if it didn't confirm a
    /// limit for each of them.
    pub fn longest_statement(&self) -> Option<Duration> {
        if self.unnamed || self.opening > 0 {
            return None;
        }
        let longest = self.known.iter().map(RecordedSession::longest_statement).collect::<Option<Vec<_>>>()?;
        longest.into_iter().max()
    }
}

/// The record of one operation. A provider that knows its sessions writes to it, and starts nothing if that fails. If the
/// connection is lost, or the whole process with it, the record still says whom to ask the server about.
#[async_trait::async_trait]
pub trait SessionJournal: Send + Sync {
    /// A new connection is about to log in.
    async fn opening(&self) -> Result<()>;
    /// The session is set up, and this is who it is. Its first read may start when this returns.
    async fn opened(&self, session: Option<RecordedSession>) -> Result<()>;
    /// This session is about to send a statement of this kind, which may start when this returns. Only a session needs
    /// it whose limit doesn't end every statement.
    async fn sending(&self, session: &RecordedSession, kind: StatementKind) -> Result<()>;
    /// The new connection never finished its login, so nothing was sent on it. As long as the record says that it is
    /// opening, time alone never ends the hold.
    fn login_failed(&self);
    /// An open session from an earlier operation may be used again only if this record names it.
    fn names(&self, session: &RecordedSession) -> bool;
    /// The lock on this record, for a read that runs in Culprit's own process and not on a server. The read keeps it
    /// until it has ended, and the lock ends with the process. So whoever gets it afterwards knows that the read has
    /// ended. Without one, such a read may not start.
    fn lock(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        None
    }
    /// How long the operation has waited for its record so far, with a write that isn't done yet. The time limits of a
    /// read are for the server, so they don't count this.
    fn waited(&self) -> std::time::Duration;
}

/// What a server says about a read that was lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReadEnd {
    Ended,
    Running,
    Unknown(EndUnknown),
}

impl ReadEnd {
    /// Every session of an operation has to end: one that runs decides, and then one that nobody knows about.
    pub fn of_all(ends: &[Self]) -> Self {
        let unknown = ends.iter().find(|end| matches!(end, Self::Unknown(_)));
        ends.iter().find(|end| **end == Self::Running).or(unknown).copied().unwrap_or(Self::Ended)
    }
}

/// The answer to one question about a lost read, and the sessions that were lost while asking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadCheck {
    pub end: ReadEnd,
    pub lost: RecordedSessions,
}

impl ReadCheck {
    pub fn unknown(reason: EndUnknown) -> Self {
        Self { end: ReadEnd::Unknown(reason), lost: RecordedSessions::default() }
    }
}

/// Why nobody can say whether a read has ended. None of these is a reason to start another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EndUnknown {
    /// This engine can't be asked.
    Unsupported,
    /// The record doesn't name every session.
    Unnamed,
    /// The login sees its own session only, so a missing one proves nothing.
    Hidden,
    /// Another server process answered, and the one that ran the read may still be there.
    OtherProcess,
    /// The server gave no answer.
    NoAnswer,
    /// The workspace can't read or write its own record of the read.
    Unrecorded,
}

#[cfg(test)]
mod tests;
