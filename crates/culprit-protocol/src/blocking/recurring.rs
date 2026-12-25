//! What the polls recorded of a wait that comes and goes. `culprit-checks` decides how long its case goes on.
use culprit_model::{Counter, UtcInstant, valid_digest, wait_resources::ObservedWaitResource};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// So many cases that have ended can still be named by a later one.
pub const MAX_ENDED_CASES: usize = 16;

/// What the polls of one scope have covered so far. Both numbers only grow, until the server starts again.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PollWatch {
    /// The source scope that the polls read.
    pub scope_id: String,
    /// When the last one was taken.
    pub at: UtcInstant,
    pub reached: WatchMark,
    /// The cases of this scope that ended last, the newest at the end.
    pub ended: Vec<EndedCase>,
}

/// How far the polls had come at one of them.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct WatchMark {
    pub polls: u32,
    /// The time that the complete ones among them cover. A failed or incomplete poll covers none.
    pub covered_ms: Counter,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct EndedCase {
    pub id: String,
    pub resource: ObservedWaitResource,
    pub last_seen_at: UtcInstant,
}

/// One wait takes milliseconds, so a poll sees it by chance. This counts how often the polls saw it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Recurrence {
    /// What the requests waited for.
    pub resource: ObservedWaitResource,
    /// How many polls saw somebody wait for it.
    pub samples: u32,
    /// How many polls were taken from the first of them to the last one.
    pub polls: u32,
    /// The largest number of requests that waited for it in one poll.
    pub most_waiting: u32,
    /// Where the polls were when they last saw it.
    pub last: WatchMark,
    /// The case of the same resource that ended before this one began.
    pub earlier: Option<EndedCase>,
}

impl PollWatch {
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.scope_id)
            && self.reached.polls > 0
            && self.ended.len() <= MAX_ENDED_CASES
            && self.ended.iter().all(EndedCase::is_valid)
    }

    /// The oldest one goes when there are too many.
    pub fn remember(&mut self, case: EndedCase) {
        if self.ended.len() >= MAX_ENDED_CASES {
            self.ended.remove(0);
        }
        self.ended.push(case);
    }
}

impl EndedCase {
    fn is_valid(&self) -> bool {
        valid_digest(&self.id) && self.resource.is_valid()
    }
}

impl Recurrence {
    pub fn is_valid(&self) -> bool {
        self.resource.is_valid()
            && (1..=self.polls).contains(&self.samples)
            && self.most_waiting > 0
            && self.last.polls > 0
            && self.earlier.as_ref().is_none_or(EndedCase::is_valid)
    }

    /// Only a poll that sees the wait again changes the record of it.
    pub fn may_become(&self, next: &Self, seen_again: bool) -> bool {
        if !seen_again {
            return self == next;
        }
        self.resource == next.resource
            && self.earlier == next.earlier
            && self.samples.saturating_add(1) == next.samples
            && self.polls < next.polls
            && self.most_waiting <= next.most_waiting
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{NativeIdentity, wait_resources::WaitResourceKind};

    fn seen() -> Recurrence {
        Recurrence {
            resource: ObservedWaitResource {
                kind: WaitResourceKind::MemoryPage,
                native: NativeIdentity::new("7:1:4144").qualified("database_id", "7"),
            },
            samples: 3,
            polls: 9,
            most_waiting: 4,
            last: WatchMark { polls: 20, covered_ms: Counter::new(60_000) },
            earlier: None,
        }
    }

    #[test]
    fn a_wait_can_not_be_seen_in_more_polls_than_there_were() {
        assert!(seen().is_valid());
        for wrong in [
            Recurrence { samples: 10, ..seen() },
            Recurrence { samples: 0, ..seen() },
            Recurrence { most_waiting: 0, ..seen() },
            Recurrence { last: WatchMark { polls: 0, covered_ms: Counter::new(0) }, ..seen() },
        ] {
            assert!(!wrong.is_valid(), "{wrong:?}");
        }
    }

    #[test]
    fn the_record_only_grows_and_only_when_the_wait_is_seen_again() {
        let again = Recurrence { samples: 4, polls: 12, most_waiting: 6, ..seen() };
        assert!(seen().may_become(&again, true) && seen().may_become(&seen(), false));
        assert!(!seen().may_become(&again, false), "nobody saw the wait");
        let mut elsewhere = again.clone();
        elsewhere.resource.native.id = "7:1:4145".into();
        for wrong in [
            seen(),
            Recurrence { samples: 5, ..again.clone() },
            Recurrence { polls: 9, ..again.clone() },
            Recurrence { most_waiting: 3, ..again.clone() },
            elsewhere,
        ] {
            assert!(!seen().may_become(&wrong, true), "{wrong:?}");
        }
    }

    #[test]
    fn only_the_newest_ended_cases_can_be_named_later() {
        let mut watch = PollWatch {
            scope_id: "a".repeat(64),
            at: UtcInstant::parse("2026-08-02T10:00:00Z").unwrap(),
            reached: WatchMark { polls: 1, covered_ms: Counter::new(0) },
            ended: vec![],
        };
        assert!(watch.is_valid());
        for number in 0..=MAX_ENDED_CASES {
            let last_seen_at = UtcInstant::parse("2026-08-02T09:00:00Z").unwrap();
            watch.remember(EndedCase { id: format!("{number:064x}"), resource: seen().resource, last_seen_at });
        }
        assert!(watch.is_valid());
        assert_eq!(watch.ended.len(), MAX_ENDED_CASES);
        assert_eq!(watch.ended[0].id, format!("{:064x}", 1));
        watch.reached.polls = 0;
        assert!(!watch.is_valid());
    }
}
