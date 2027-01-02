//! What the polls recorded of a wait that comes and goes. `culprit-checks` decides how long its case goes on.
use super::{
    client::ClientWait,
    earlier_texts::{self, EarlierTexts, MAX_EARLIER_READS},
    long_runs::{LongRequest, MAX_LONG_REQUESTS},
    spoken_for::{MAX_SPOKEN_FOR, SpokenFor},
};
use crate::{
    ActivityWaitClass, DiagnosticCaptureRef, SourcePartition, UnknownWaitOwner, activity::ActivityCounters,
    collector_fleet::MissingIdentity,
};
use culprit_model::{
    ActivityKey, Counter, UtcInstant, identity::valid_activity_label, valid_digest,
    wait_resources::ObservedWaitResource,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PollWatch {
    /// The source scope that the polls read.
    pub scope_id: String,
    /// The server that was polled, in the run that it was in.
    pub partition: SourcePartition,
    /// The last poll didn't say when its server was started, and the sessions are followed all the same.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub hides_its_start: bool,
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
    /// Requests whose own work says whether they stand still, and not the time of their wait.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<StillRequest>>", optional)]
    pub still: Vec<StillRequest>,
    /// So many more of all kinds don't fit in here. The next poll can't recognize them.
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

/// A request in a wait, and what it had done when a poll first saw it like that.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StillRequest {
    pub request: ActivityKey,
    pub wait_type: String,
    /// It has done nothing since then.
    pub since: UtcInstant,
    pub work: ActivityCounters,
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
    /// One client that doesn't take its rows.
    Client(ClientWait),
    /// Locks that the read doesn't name, because the server only counted those who wait. With why nobody knows who has
    /// them.
    Unnamed(UnknownWaitOwner),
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
            && (!self.hides_its_start || self.partition.hidden_part() == Some(MissingIdentity::Epoch))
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

    /// Some cases didn't take what this poll said about them: these didn't end, and those never opened.
    pub(super) fn take_back(&mut self, didnt_end: &BTreeSet<&str>, didnt_open: &BTreeSet<&str>) {
        self.ended.retain(|case| !didnt_end.contains(case.id.as_str()));
        self.spoken_for.retain(|one| !didnt_open.contains(one.case.id.as_str()));
    }
}

impl WaitCrowd {
    pub(super) fn is_named(&self) -> bool {
        const MAX_TROUBLE_BYTES: usize = 1_024;
        (1..=MAX_TROUBLE_BYTES).contains(&self.trouble.len())
    }
}

impl StillRequest {
    pub fn is_same_wait(&self, other: &Self) -> bool {
        self.request == other.request && self.wait_type == other.wait_type
    }

    fn is_valid(&self) -> bool {
        self.request.is_valid() && valid_activity_label(&self.wait_type) && self.work.is_valid()
    }
}

impl ShortWaits {
    fn is_valid(&self) -> bool {
        self.unmeasured.len() <= MAX_SHORT_WAITS
            && self.unmeasured.iter().all(|wait| wait.request.is_valid() && valid_activity_label(&wait.wait_type))
            && self.crowds.len() <= MAX_SHORT_WAITS
            && self.crowds.iter().all(WaitCrowd::is_named)
            && self.still.len() <= MAX_SHORT_WAITS
            && self.still.iter().all(StillRequest::is_valid)
    }

    pub fn remember_unmeasured(&mut self, wait: UnmeasuredWait) {
        self.left_out = self.left_out.saturating_add(keep(&mut self.unmeasured, wait));
    }

    pub fn remember_crowd(&mut self, crowd: WaitCrowd) {
        self.left_out = self.left_out.saturating_add(keep(&mut self.crowds, crowd));
    }

    /// An incomplete poll already has what the one before knew of the request. This replaces it.
    pub fn remember_still(&mut self, request: StillRequest) {
        self.still.retain(|known| !known.is_same_wait(&request));
        self.left_out = self.left_out.saturating_add(keep(&mut self.still, request));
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
            Self::Shortage(_) | Self::Unnamed(_) => true,
            Self::Client(client) => client.is_valid(),
        }
    }

    /// `None` if the server doesn't name what they wait for.
    pub fn resource(&self) -> Option<&ObservedWaitResource> {
        match self {
            Self::Resource(resource) => Some(resource),
            Self::Shortage(_) | Self::Client(_) | Self::Unnamed(_) => None,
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
    use crate::blocking::{earlier_texts::tests::read, long_runs::tests::long_request};
    use culprit_model::{NativeActivityIdentity, NativeIdentity, wait_resources::WaitResourceKind};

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
            partition: SourcePartition::Target,
            hides_its_start: false,
            at: UtcInstant::parse("2026-08-02T10:00:00Z").unwrap(),
            reached: WatchMark { polls: 1, covered_ms: Counter::new(0) },
            ended: vec![],
            short: ShortWaits::default(),
            pausing: vec![],
            long: vec![],
            texts: vec![],
            spoken_for: vec![],
        }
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
    fn still(session: &str) -> StillRequest {
        StillRequest {
            request: ActivityKey {
                session: NativeActivityIdentity { id: session.into(), ..long_request().request.session },
                ..long_request().request
            },
            wait_type: "LOCK".into(),
            since: long_request().seen_at,
            work: ActivityCounters::default(),
        }
    }

    fn ended(id: &str) -> EndedCase {
        EndedCase { id: id.repeat(64), waited_for: seen().waited_for, last_seen_at: long_request().seen_at }
    }

    /// The next poll compares itself with these, so none of them may be made up or grow without an end.
    #[test]
    fn what_the_polls_remember_is_named_and_has_its_limits() {
        let valid = |change: fn(&mut PollWatch)| {
            let mut watch = PollWatch {
                ended: vec![ended("b")],
                pausing: vec![PausingRequest { request: long_request().request, at_work_ms: None }],
                long: vec![long_request()],
                texts: vec![read("poll", &['a'])],
                ..watch()
            };
            change(&mut watch);
            watch.is_valid()
        };
        assert!(valid(|_| {}));
        assert!(!valid(|watch| watch.scope_id.clear()));
        assert!(!valid(|watch| watch.hides_its_start = true), "its server says when it started");
        assert!(!valid(|watch| watch.ended = vec![ended("b"); MAX_ENDED_CASES + 1]));
        assert!(!valid(|watch| watch.ended.push(ended("bc"))));
        let of_nothing = |watch: &mut PollWatch| {
            let Contended::Resource(resource) = &mut watch.ended[0].waited_for else { unreachable!() };
            resource.native = NativeIdentity::new("");
        };
        assert!(!valid(of_nothing));
        assert!(!valid(|watch| watch.pausing = vec![watch.pausing[0].clone(); MAX_PAUSING_REQUESTS + 1]));
        assert!(!valid(|watch| watch.pausing[0].request.request = None));
        assert!(!valid(|watch| watch.pausing[0].request.session.id.clear()));
        assert!(!valid(|watch| watch.long = vec![long_request(); MAX_LONG_REQUESTS + 1]));
        assert!(!valid(|watch| watch.long[0].request.request = None));
        assert!(!valid(|watch| watch.texts = vec![read("poll", &['a']); MAX_EARLIER_READS + 1]));
        assert!(!valid(|watch| watch.texts.push(read("empty", &[]))));
        assert!(!valid(|watch| watch.short.still = vec![still("")]), "the short waits count as well");
    }

    /// They decide whether a crowd opens an incident. One that names nobody would count for every trouble.
    #[test]
    fn the_short_waits_are_named_and_have_their_limits() {
        let crowd = |length: usize| WaitCrowd { trouble: "c".repeat(length), at: long_request().seen_at };
        let unmeasured = |session: &str, wait_type: &str| {
            let request = still(session).request;
            UnmeasuredWait { request, wait_type: wait_type.into() }
        };
        let full = ShortWaits {
            unmeasured: vec![unmeasured("42", "LOCK"); MAX_SHORT_WAITS],
            crowds: vec![crowd(1_024); MAX_SHORT_WAITS],
            still: vec![still("42"); MAX_SHORT_WAITS],
            left_out: 0,
        };
        assert!(full.is_valid() && ShortWaits::default().is_valid());
        let some = ShortWaits::default;
        let impossible = ActivityCounters { page_server_reads: Some(Counter::new(u64::MAX)), ..Default::default() };
        for wrong in [
            ShortWaits { unmeasured: vec![unmeasured("42", "LOCK"); MAX_SHORT_WAITS + 1], ..some() },
            ShortWaits { unmeasured: vec![unmeasured("", "LOCK")], ..some() },
            ShortWaits { unmeasured: vec![unmeasured("42", "")], ..some() },
            ShortWaits { crowds: vec![crowd(1); MAX_SHORT_WAITS + 1], ..some() },
            ShortWaits { crowds: vec![crowd(0)], ..some() },
            ShortWaits { crowds: vec![crowd(1_025)], ..some() },
            ShortWaits { still: vec![still("42"); MAX_SHORT_WAITS + 1], ..some() },
            ShortWaits { still: vec![still("")], ..some() },
            ShortWaits { still: vec![StillRequest { wait_type: String::new(), ..still("42") }], ..some() },
            ShortWaits { still: vec![StillRequest { work: impossible, ..still("42") }], ..some() },
        ] {
            assert!(!wrong.is_valid(), "{wrong:?}");
        }
    }

    /// A request that stands still is one line, and each wait behind the limit is counted once.
    #[test]
    fn a_later_poll_replaces_what_it_knew_of_a_request_and_counts_those_without_room() {
        let mut short = ShortWaits::default();
        short.remember_still(still("42"));
        let later = UtcInstant::parse("2026-11-13T10:05:00Z").unwrap();
        short.remember_still(StillRequest { since: later.clone(), ..still("42") });
        assert_eq!((short.still.len(), &short.still[0].since), (1, &later));
        short.remember_still(StillRequest { wait_type: "IO".into(), ..still("42") });
        short.remember_still(still("43"));
        assert_eq!((short.still.len(), short.left_out), (3, 0), "another wait, and another request");
        for session in 100..100 + MAX_SHORT_WAITS {
            short.remember_still(still(&session.to_string()));
        }
        assert_eq!((short.still.len(), short.left_out), (MAX_SHORT_WAITS, 3));
        short.remember_still(short.still[5].clone());
        assert_eq!((short.still.len(), short.left_out), (MAX_SHORT_WAITS, 3), "it's there already");
    }
}
