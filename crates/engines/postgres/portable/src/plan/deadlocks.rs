//! PostgreSQL log registration and the checks shared with captured DETAIL evidence.

use std::collections::BTreeSet;

use culprit_model::plan::{Claim, DeadlockRegistration};
#[cfg(feature = "plan-codecs")]
use culprit_model::{
    Result,
    deadlock::Deadlock,
    plan::{ClockWitness, DeadlockCodec},
};

#[cfg(feature = "plan-codecs")]
mod decoder;

#[cfg(feature = "plan-codecs")]
pub use decoder::{DeadlockLogContext, parse_deadlock_details, parse_deadlock_log};

pub const MAX_POSTGRES_DEADLOCK_EDGES: usize = 128;

pub const DEADLOCK_POSTGRES_LOG: DeadlockRegistration = DeadlockRegistration {
    tag: "postgres-log",
    priority: 2,
    detect,
    #[cfg(feature = "plan-codecs")]
    codec: Some(&LogCodec),
    #[cfg(not(feature = "plan-codecs"))]
    codec: None,
};

fn detect(text: &str) -> Claim {
    if text.contains("deadlock detected") { Claim::Match } else { Claim::NoMatch }
}

#[cfg(feature = "plan-codecs")]
struct LogCodec;

#[cfg(feature = "plan-codecs")]
impl DeadlockCodec for LogCodec {
    fn parse(&self, text: &str, _clock: Option<ClockWitness>) -> Result<Vec<Deadlock>> {
        Ok(parse_deadlock_log(text))
    }
}

fn native_pid(value: &str) -> bool {
    value.len() <= 10 && value.parse::<i32>().is_ok_and(|pid| pid > 0 && pid.to_string() == value)
}

pub fn postgres_log_lock_mode_is_valid(value: &str) -> bool {
    matches!(
        value,
        "AccessShareLock"
            | "RowShareLock"
            | "RowExclusiveLock"
            | "ShareUpdateExclusiveLock"
            | "ShareLock"
            | "ShareRowExclusiveLock"
            | "ExclusiveLock"
            | "AccessExclusiveLock"
    )
}

/// PostgreSQL's native deadlock report describes one closed cycle. A tail into another cycle, a self-loop or
/// disconnected cycles cannot qualify the reported graph, even when every PID has some edge.
pub fn postgres_deadlock_cycle_is_valid<'a>(edges: impl IntoIterator<Item = (&'a str, &'a str)>) -> bool {
    let mut waits = std::collections::BTreeMap::new();
    for (waiter, holder) in edges {
        if waits.len() == MAX_POSTGRES_DEADLOCK_EDGES
            || waiter == holder
            || !native_pid(waiter)
            || !native_pid(holder)
            || waits.insert(waiter, holder).is_some()
        {
            return false;
        }
    }
    let Some((&start, _)) = waits.first_key_value() else { return false };
    if waits.len() < 2 {
        return false;
    }
    let mut visited = BTreeSet::new();
    let mut participant = start;
    while visited.insert(participant) {
        let Some(holder) = waits.get(participant) else { return false };
        participant = holder;
    }
    participant == start && visited.len() == waits.len()
}
