//! What the polls recorded of a wait that comes and goes. `culprit-checks` decides how long its case goes on.
use super::{
    earlier_texts::{self, EarlierTexts, MAX_EARLIER_READS},
    long_runs::{LongRequest, MAX_LONG_REQUESTS},
    spoken_for::{MAX_SPOKEN_FOR, SpokenFor},
};
use crate::{ActivityWaitClass, DiagnosticCaptureRef};
use culprit_model::{
    ActivityKey, Counter, UtcInstant, identity::valid_activity_label, valid_digest,
    wait_resources::ObservedWaitResource,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// So many cases that have ended can still be named by a later one.
pub const MAX_ENDED_CASES: usize = 16;
/// So many short waits of each kind can be recognized by the next poll.
pub const MAX_SHORT_WAITS: usize = 64;
/// So many requests that pause between their rounds can be recognized by the next poll.
pub const MAX_PAUSING_REQUESTS: usize = 64;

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
    pub short: ShortWaits,
    /// Requests that a poll has seen in a pause of their own, those that run longest first.
    pub pausing: Vec<PausingRequest>,
    /// Requests that have run for long, the longest first.
    pub long: Vec<LongRequest>,
    /// What earlier reads brought back of statements, the newest at the end.
    pub texts: Vec<EarlierTexts>,
    /// Requests that the polls of the last minutes saw wait for a lock that has a case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<SpokenFor>>", optional)]
    pub spoken_for: Vec<SpokenFor>,
    /// What many waited for at once in the last recorded read of each scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<RecordedCrowd>>", optional)]
    pub recorded: Vec<RecordedCrowd>,
}

/// A request that works in rounds. The server measures it from its start and doesn't say that it paused.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PausingRequest {
    pub request: ActivityKey,
    /// How long the polls have seen it at work since its last pause. `None` while it pauses.
    pub at_work_ms: Option<Counter>,
}

/// Waits that opened no case, because one poll can't show that they go on. The next complete poll can.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ShortWaits {
    /// The server doesn't say how long these had lasted.
    pub unmeasured: Vec<UnmeasuredWait>,
    /// Many sessions waited for the same thing at once, each of them only for a moment.
    pub crowds: Vec<WaitCrowd>,
    /// So many more of both kinds don't fit in here. The next poll can't recognize them.
    pub left_out: u32,
}

/// The same request in the same kind of wait.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct UnmeasuredWait {
    pub request: ActivityKey,
    pub wait_type: String,
}

/// Many sessions that waited for the same thing at once.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct WaitCrowd {
    /// What they waited for, in the words of its owner. It is only compared.
    pub trouble: String,
    pub at: UtcInstant,
}

/// A crowd that a recorded read showed and no poll. Only the next read of the same scope can show that it goes on.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct RecordedCrowd {
    /// The digest of what the read covers.
    pub scope: String,
    pub crowd: WaitCrowd,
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

/// What several requests wait for at the same time.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum Contended {
    /// One thing that the server names, such as a page.
    Resource(ObservedWaitResource),
    /// Something that all of them need, such as memory for their queries. The server says only what kind of wait it is.
    Shortage(ActivityWaitClass),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct EndedCase {
    pub id: String,
    pub waited_for: Contended,
    pub last_seen_at: UtcInstant,
}

/// One wait takes milliseconds, so a poll sees it by chance. This counts how often the polls saw it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct WaitRecurrence {
    /// What the requests waited for.
    pub waited_for: Contended,
    /// How many polls saw somebody wait for it.
    pub samples: u32,
    /// How many polls were taken from the first of them to the last one.
    pub polls: u32,
    /// The largest number of requests that waited for it in one poll.
    pub most_waiting: u32,
    /// The requests of all these polls together. One that was still waiting at the next poll counts again.
    pub waiting: u32,
    /// Where the polls were when they last saw it.
    pub last: WatchMark,
    /// The case about the same that ended before this one began.
    pub earlier: Option<EndedCase>,
}

impl PollWatch {
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.scope_id)
            && self.reached.polls > 0
            && self.ended.len() <= MAX_ENDED_CASES
            && self.ended.iter().all(EndedCase::is_valid)
            && self.short.is_valid()
            && self.pausing.len() <= MAX_PAUSING_REQUESTS
            && self.pausing.iter().all(|one| one.request.request.is_some() && one.request.is_valid())
            && self.long.len() <= MAX_LONG_REQUESTS
            && self.long.iter().all(LongRequest::is_valid)
            && self.texts.len() <= MAX_EARLIER_READS
            && self.texts.iter().all(EarlierTexts::is_valid)
            && self.spoken_for.len() <= MAX_SPOKEN_FOR
            && self.spoken_for.iter().all(SpokenFor::is_valid)
            && self.recorded.len() <= MAX_SHORT_WAITS
            && self.recorded.iter().all(|one| valid_digest(&one.scope) && one.crowd.is_named())
    }

    /// The crowds of the newest read of `scope` replace those of the one before.
    pub fn remember_recorded(&mut self, scope: &str, crowds: impl IntoIterator<Item = WaitCrowd>) {
        self.recorded.retain(|one| one.scope != scope);
        let room = MAX_SHORT_WAITS.saturating_sub(self.recorded.len());
        self.recorded.extend(crowds.into_iter().take(room).map(|crowd| RecordedCrowd { scope: scope.into(), crowd }));
    }

    pub fn remember_texts(&mut self, read: EarlierTexts) {
        earlier_texts::keep(&mut self.texts, read);
    }

    /// What has to stay in the store as long as the next poll can still use it.
    pub fn captures(&self) -> impl Iterator<Item = &DiagnosticCaptureRef> {
        self.texts.iter().map(|read| &read.capture)
    }

    /// The oldest one goes when there are too many.
    pub fn remember(&mut self, case: EndedCase) {
        if self.ended.len() >= MAX_ENDED_CASES {
            self.ended.remove(0);
        }
        self.ended.push(case);
    }
}

impl WaitCrowd {
    fn is_named(&self) -> bool {
        const MAX_TROUBLE_BYTES: usize = 1_024;
        (1..=MAX_TROUBLE_BYTES).contains(&self.trouble.len())
    }
}

impl ShortWaits {
    fn is_valid(&self) -> bool {
        self.unmeasured.len() <= MAX_SHORT_WAITS
            && self.unmeasured.iter().all(|wait| wait.request.is_valid() && valid_activity_label(&wait.wait_type))
            && self.crowds.len() <= MAX_SHORT_WAITS
            && self.crowds.iter().all(WaitCrowd::is_named)
    }

    pub fn remember_unmeasured(&mut self, wait: UnmeasuredWait) {
        self.left_out = self.left_out.saturating_add(keep(&mut self.unmeasured, wait));
    }

    pub fn remember_crowd(&mut self, crowd: WaitCrowd) {
        self.left_out = self.left_out.saturating_add(keep(&mut self.crowds, crowd));
    }
}

/// The first ones stay when there are too many. Returns how many were left out.
fn keep<T: PartialEq>(kept: &mut Vec<T>, one: T) -> u32 {
    if kept.contains(&one) {
        return 0;
    }
    if kept.len() >= MAX_SHORT_WAITS {
        return 1;
    }
    kept.push(one);
    0
}

impl Contended {
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Resource(resource) => resource.is_valid(),
            Self::Shortage(_) => true,
        }
    }

    /// `None` if the server doesn't name what they wait for.
    pub fn resource(&self) -> Option<&ObservedWaitResource> {
        match self {
            Self::Resource(resource) => Some(resource),
            Self::Shortage(_) => None,
        }
    }
}

impl EndedCase {
    fn is_valid(&self) -> bool {
        valid_digest(&self.id) && self.waited_for.is_valid()
    }
}

impl WaitRecurrence {
    pub fn is_valid(&self) -> bool {
        self.waited_for.is_valid()
            && (1..=self.polls).contains(&self.samples)
            && self.most_waiting > 0
            && self.waiting >= self.most_waiting.max(self.samples)
            && self.last.polls > 0
            && self.earlier.as_ref().is_none_or(EndedCase::is_valid)
    }

    /// Only a poll that sees the wait again changes the record of it.
    pub fn may_become(&self, next: &Self, seen_again: bool) -> bool {
        if !seen_again {
            return self == next;
        }
        self.waited_for == next.waited_for
            && self.earlier == next.earlier
            && self.samples.saturating_add(1) == next.samples
            && self.polls < next.polls
            && self.most_waiting <= next.most_waiting
            && self.waiting < next.waiting
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{NativeIdentity, wait_resources::WaitResourceKind};

    fn seen() -> WaitRecurrence {
        WaitRecurrence {
            waited_for: Contended::Resource(ObservedWaitResource {
                kind: WaitResourceKind::MemoryPage,
                native: NativeIdentity::new("7:1:4144").qualified("database_id", "7"),
            }),
            samples: 3,
            polls: 9,
            most_waiting: 4,
            waiting: 7,
            last: WatchMark { polls: 20, covered_ms: Counter::new(60_000) },
            earlier: None,
        }
    }

    #[test]
    fn a_wait_can_not_be_seen_in_more_polls_than_there_were() {
        assert!(seen().is_valid());
        for wrong in [
            WaitRecurrence { samples: 10, ..seen() },
            WaitRecurrence { samples: 0, ..seen() },
            WaitRecurrence { most_waiting: 0, ..seen() },
            WaitRecurrence { waiting: 3, ..seen() },
            WaitRecurrence { samples: 8, ..seen() },
            WaitRecurrence { last: WatchMark { polls: 0, covered_ms: Counter::new(0) }, ..seen() },
        ] {
            assert!(!wrong.is_valid(), "{wrong:?}");
        }
    }

    #[test]
    fn the_record_only_grows_and_only_when_the_wait_is_seen_again() {
        let again = WaitRecurrence { samples: 4, polls: 12, most_waiting: 6, waiting: 13, ..seen() };
        assert!(seen().may_become(&again, true) && seen().may_become(&seen(), false));
        assert!(!seen().may_become(&again, false), "nobody saw the wait");
        let mut elsewhere = again.clone();
        elsewhere.waited_for = Contended::Shortage(ActivityWaitClass::ExecutionGrant);
        for wrong in [
            seen(),
            WaitRecurrence { samples: 5, ..again.clone() },
            WaitRecurrence { polls: 9, ..again.clone() },
            WaitRecurrence { most_waiting: 3, ..again.clone() },
            WaitRecurrence { waiting: 7, ..again.clone() },
            elsewhere,
        ] {
            assert!(!seen().may_become(&wrong, true), "{wrong:?}");
        }
    }

    fn watch() -> PollWatch {
        PollWatch {
            scope_id: "a".repeat(64),
            at: UtcInstant::parse("2026-08-02T10:00:00Z").unwrap(),
            reached: WatchMark { polls: 1, covered_ms: Counter::new(0) },
            ended: vec![],
            short: ShortWaits::default(),
            pausing: vec![],
            long: vec![],
            texts: vec![],
            spoken_for: vec![],
            recorded: vec![],
        }
    }

    #[test]
    fn a_recorded_read_replaces_only_what_the_one_before_it_showed_of_the_same_scope() {
        let mut watch = watch();
        let at = watch.at.clone();
        let crowd = |trouble: &str| WaitCrowd { trouble: trouble.into(), at: at.clone() };
        let (one, other) = ("1".repeat(64), "2".repeat(64));
        watch.remember_recorded(&one, [crowd("workers")]);
        watch.remember_recorded(&other, [crowd("memory")]);
        let kept = |watch: &PollWatch| watch.recorded.iter().map(|one| one.crowd.trouble.clone()).collect::<Vec<_>>();
        assert_eq!(kept(&watch), ["workers", "memory"]);
        watch.remember_recorded(&one, []);
        assert_eq!(kept(&watch), ["memory"], "nobody waits for a worker any more");
        watch.remember_recorded(&one, (0..MAX_SHORT_WAITS).map(|number| crowd(&number.to_string())));
        assert_eq!(watch.recorded.len(), MAX_SHORT_WAITS);
        assert!(watch.is_valid());
        watch.recorded[0].scope = "no digest".into();
        assert!(!watch.is_valid());
    }

    #[test]
    fn only_the_newest_ended_cases_can_be_named_later() {
        let mut watch = watch();
        assert!(watch.is_valid());
        for number in 0..=MAX_ENDED_CASES {
            let last_seen_at = UtcInstant::parse("2026-08-02T09:00:00Z").unwrap();
            watch.remember(EndedCase { id: format!("{number:064x}"), waited_for: seen().waited_for, last_seen_at });
        }
        assert!(watch.is_valid());
        assert_eq!(watch.ended.len(), MAX_ENDED_CASES);
        assert_eq!(watch.ended[0].id, format!("{:064x}", 1));
        watch.reached.polls = 0;
        assert!(!watch.is_valid());
    }
}
