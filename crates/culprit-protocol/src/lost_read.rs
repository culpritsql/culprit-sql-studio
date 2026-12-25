//! A read whose end nobody confirmed, and what its server says about it afterwards.
use culprit_model::Result;
use serde::{Deserialize, Serialize};
use std::{any::Any, sync::Arc};

/// Who one native session is, in the words of its engine. Only that engine's provider reads them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RecordedSession(String);

impl RecordedSession {
    const MAX_BYTES: usize = 1024;

    pub fn new(identity: String) -> Option<Self> {
        Some(Self(identity)).filter(Self::is_valid)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    fn is_valid(&self) -> bool {
        !self.0.is_empty() && self.0.len() <= Self::MAX_BYTES
    }
}

/// Every session that one operation may have read on. Each is written down before its first read.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedSessions {
    /// Connections that may still be logging in. No read was sent on them.
    pub opening: u32,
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
    pub fn add(&mut self, session: Option<RecordedSession>) {
        match session {
            Some(session) if self.known.contains(&session) => {}
            Some(session) if self.known.len() < Self::MAX => self.known.push(session),
            _ => self.unnamed = true,
        }
    }
    pub fn extend(&mut self, other: Self) {
        self.opening = self.opening.saturating_add(other.opening);
        self.unnamed |= other.unnamed;
        other.known.into_iter().for_each(|session| self.add(Some(session)));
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
mod tests {
    use super::{EndUnknown::Hidden, ReadEnd::*, *};

    #[test]
    fn an_operation_ends_with_its_last_session() {
        assert_eq!(ReadEnd::of_all(&[]), Ended);
        assert_eq!(ReadEnd::of_all(&[Ended, Unknown(Hidden)]), Unknown(Hidden));
        assert_eq!(ReadEnd::of_all(&[Unknown(Hidden), Ended, Running]), Running);
    }
}
