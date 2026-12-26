//! What tells one deadlock from every other one.

use crate::Digest;
use serde::Serialize;

/// What a server itself says about one deadlock. The engine that wrote the deadlock fills this in, and [`Self::id`] makes
/// the ID from it. So a deadlock has the same ID in the app, in the collector and in a file, also after somebody copied it.
///
/// Only the server's own numbers, addresses and times belong here. Everybody may see the ID, so no statement, input of a
/// session or key of a lock goes in: somebody could try values until one fits. Where a reader found the deadlock doesn't go
/// in either.
#[derive(Serialize, Clone, Debug, Default)]
pub struct DeadlockIdentity {
    /// When it happened, in the server's words. An engine leaves it out if a reader may lack it and the rest says enough.
    pub at: Option<String>,
    pub participants: Vec<DeadlockParticipant>,
    /// The locks of the cycle by the server's numbers.
    pub locks: Vec<String>,
}

/// One session or transaction of a deadlock.
#[derive(Serialize, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeadlockParticipant {
    pub victim: bool,
    /// What the server calls it, each with the name of the number.
    pub numbers: Vec<(&'static str, String)>,
}

impl DeadlockIdentity {
    /// The order in which a reader found the participants and the locks doesn't count.
    pub fn id(mut self) -> Digest {
        self.participants.sort();
        self.locks.sort();
        self.locks.dedup();
        Digest::id(&("deadlock-1", self)).expect("texts always become JSON")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(at: &str, participants: [(bool, &str); 2], locks: &[&str]) -> Digest {
        let participant = |(victim, session): (bool, &str)| DeadlockParticipant {
            victim,
            numbers: vec![("session", session.into())],
        };
        DeadlockIdentity {
            at: Some(at.into()),
            participants: participants.map(participant).into(),
            locks: locks.iter().map(|lock| (*lock).to_owned()).collect(),
        }
        .id()
    }

    #[test]
    fn a_deadlock_keeps_its_id_in_every_order_and_another_one_has_its_own() {
        let original = found("12:00:01", [(true, "61"), (false, "64")], &["lock 1", "lock 2"]);
        assert_eq!(original, found("12:00:01", [(false, "64"), (true, "61")], &["lock 2", "lock 1", "lock 2"]));
        for other in [
            found("12:00:02", [(true, "61"), (false, "64")], &["lock 1", "lock 2"]),
            found("12:00:01", [(false, "61"), (true, "64")], &["lock 1", "lock 2"]),
            found("12:00:01", [(true, "61"), (false, "65")], &["lock 1", "lock 2"]),
            found("12:00:01", [(true, "61"), (false, "64")], &["lock 1", "lock 3"]),
        ] {
            assert_ne!(original, other);
        }
    }
}
