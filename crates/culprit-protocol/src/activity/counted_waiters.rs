//! How many statements wait for a session, as the server counts them.
use super::UnknownWaitOwner;
use culprit_model::Counter;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Counted over all nodes of a cluster. Each node records who waits only for the parts of the data that it leads, so a
/// read of one node can't name all of them.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CountedWaiters {
    /// The server can leave some out, so there can be more. Zero says that nobody waits.
    pub at_least: u32,
    /// How long the one had waited that waited longest.
    pub longest_ms: Option<Counter>,
}

/// So many sessions wait for a lock, says the server, but the read couldn't find out who.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct UnnamedWaiters {
    pub waiters: CountedWaiters,
    /// Why nobody knows whom they wait for.
    pub holder: UnknownWaitOwner,
}

impl CountedWaiters {
    /// What two counts of the same moment say together. They can have counted the same ones, so they are never added up.
    pub fn and(self, other: Self) -> Self {
        Self { at_least: self.at_least.max(other.at_least), longest_ms: self.longest_ms.max(other.longest_ms) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_counts_of_one_moment_are_never_added_up() {
        let count =
            |at_least, longest_ms: Option<u64>| CountedWaiters { at_least, longest_ms: longest_ms.map(Counter::new) };
        let (few, many) = (count(3, Some(9)), count(5, None));
        assert_eq!((few.and(many), many.and(few)), (count(5, Some(9)), count(5, Some(9))));
        assert_eq!(count(0, None).and(count(0, None)), count(0, None));
    }
}
