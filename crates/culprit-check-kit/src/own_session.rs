//! What an engine says of its own sessions when a person asks who is connected.
//!
//! The shared census counts the sessions, groups their clients and words the report. Which database a session works for,
//! and which of its clocks can be compared, only the engine knows. A census is about one server, so its engine is chosen
//! once, and every row is read as that engine's.
use culprit_model::{ActivityKey, Counter, i18n::Message, plan::ActivityClient};
use culprit_protocol::{
    activity::{ActivityCounters, NativeSessionDetails},
    reports::session_census_report::{RecentClientDisposition, SessionCensusField, SessionClientDatabase},
};
use std::convert::Infallible;

/// What all engines record alike about a session, for an engine that needs it to name the session's client.
pub struct SessionRow<'a> {
    pub key: &'a ActivityKey,
    /// The kind of work that the server names, not the text of a statement.
    pub command: Option<&'a str>,
    pub client: Option<&'a ActivityClient>,
    pub counters: &'a ActivityCounters,
    pub last_request_end_age_ms: Option<Counter>,
}

/// The databases that a server names for a session, as it names them. `None` where it names none.
#[derive(Default)]
pub struct SessionDatabases<'a> {
    pub session_id: Option<&'a str>,
    pub session_name: Option<&'a str>,
    pub request_id: Option<&'a str>,
}

/// The client that a session belongs to, with what belongs to the whole session and not to one of its requests.
pub struct SessionClient<'a> {
    pub database: SessionClientDatabase,
    pub times: SessionTimes<'a>,
    /// As the server wrote it, because it can be negative.
    pub elapsed_ms: Option<&'a str>,
}

#[derive(PartialEq, Eq, Clone, Copy)]
pub enum SessionTimes<'a> {
    OffsetFree { login: &'a str, last_end: Option<&'a str> },
    BackendUtc { started: &'a str },
    Unavailable,
}

/// Source-owned recency and connection details are optional. Missing evidence is never an observed zero.
pub struct RecentPolicy<R> {
    pub window_ms: u32,
    pub reported_label_policy: &'static str,
    /// The programs that people use to look at the server, by the name they give themselves. Their sessions are left out.
    pub excluded_programs: &'static [&'static str],
    pub combine: fn(R, R) -> Option<R>,
    pub disposition: fn(&R) -> RecentClientDisposition,
    pub append_fields: fn(&mut Vec<SessionCensusField>, &[&R]),
}

/// How an engine tells the clients that worked lately from the rest.
pub struct RecentClients<'a, Own: 'a, R> {
    pub of: fn(&'a Own, &SessionRow<'a>) -> R,
    pub policy: RecentPolicy<R>,
}

pub trait OwnSession: NativeSessionDetails + 'static {
    /// What one row says about how lately its session worked. `Infallible` for an engine that can't tell.
    type Recent<'a>;

    fn databases(&self) -> SessionDatabases<'_>;

    /// What only this engine records about a session, below the fields that all of them have.
    fn fields(&self, row: &SessionRow<'_>) -> Vec<SessionCensusField>;

    /// `None` if the session isn't a client's, or if nothing says which database it works for. It is then counted and
    /// not grouped.
    fn client<'a>(&'a self, row: &SessionRow<'a>) -> Option<SessionClient<'a>>;

    /// What this session can't tell. The first session that says something speaks for the whole census.
    fn limitation(&self) -> Option<Message>;

    /// `None` if the engine doesn't tell the clients that worked lately from the rest.
    fn recent<'a>() -> Option<RecentClients<'a, Self, Self::Recent<'a>>>;
}

/// For an engine that says nothing of its own about a session. Its census still counts them.
impl OwnSession for Infallible {
    type Recent<'a> = Self;

    fn databases(&self) -> SessionDatabases<'_> {
        match *self {}
    }

    fn fields(&self, _: &SessionRow<'_>) -> Vec<SessionCensusField> {
        match *self {}
    }

    fn client<'a>(&'a self, _: &SessionRow<'a>) -> Option<SessionClient<'a>> {
        match *self {}
    }

    fn limitation(&self) -> Option<Message> {
        match *self {}
    }

    fn recent<'a>() -> Option<RecentClients<'a, Self, Self>> {
        None
    }
}
