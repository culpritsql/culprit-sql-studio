//! What an engine says of the requests that a poll of its sessions shows.
use culprit_model::{Counter, i18n::Message};

/// The words are said beside the shared ones while nobody knows why a request takes so long. The shared rule decides when.
#[derive(Clone, Copy)]
pub struct RequestPolicy {
    /// Whether a request can still wait after its last statement has ended.
    pub waits_between_statements: bool,
    /// Where to look for the reason that a request takes so long.
    pub long_request: fn(LongRequest<'_>) -> Message,
    /// Whether a poll names every kind of wait that this server has. Only then does a request without a named wait wait
    /// for nothing. Otherwise the most that can be said is that it doesn't wait for a lock.
    pub names_every_wait: bool,
    /// `None` if no request waits for the lock of another one here.
    pub locks: Option<LockWords>,
}

/// What the poll shows of a request that takes long.
#[derive(Clone, Copy)]
pub struct LongRequest<'a> {
    pub session: &'a str,
    /// The server still compiles it, so it has no plan yet.
    pub is_compiling: bool,
    /// How long it had run when the poll saw it. `None` if the server didn't say.
    pub ran_for_ms: Option<Counter>,
    /// The poll saw it run, and the closer look after it no longer found it on the server.
    pub closer_look_found_it_gone: bool,
}

#[derive(Clone, Copy)]
pub struct LockWords {
    /// Where the server shows who holds the lock that this session waits for.
    pub holders: fn(&str) -> Message,
    /// What a login needs to see the sessions of everybody.
    pub all_sessions: fn() -> Message,
    /// What a login needs to end the session of somebody else, and what that costs here.
    pub end_session: fn() -> Message,
}
