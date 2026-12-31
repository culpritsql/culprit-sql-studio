//! Requests whose wait for a lock already has a case. A source that saw the same wait by itself has nothing to add to it.
use culprit_model::{ActivityKey, UtcInstant, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MAX_SPOKEN_FOR: usize = 64;

/// Why a request counts as one that waits for the lock of an incident.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum KnownBy {
    /// A poll saw it wait for this lock.
    Name,
    /// The server counted more statements that wait than it named, and this one can be among them.
    Count,
    /// So many requests waited for locks that the polls couldn't remember all of them, and this one can be among them.
    Crowd,
    /// It isn't about a lock: the whole server is short of what this request waits for, and that incident is the server's.
    Server,
}

/// The incident of the polls that follows a lock, and what it has to do with one request.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CaseLink {
    pub id: String,
    pub first_seen_at: UtcInstant,
    pub known_by: KnownBy,
}

/// A request that polls saw wait while this case was open.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SpokenFor {
    pub request: ActivityKey,
    /// The first and the last poll that saw it.
    pub from: UtcInstant,
    pub until: UtcInstant,
    pub case: CaseLink,
}

/// Samples of another source that show the same request of a session in the same wait, the first of them and the last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampledWait {
    /// The session as the polls name it. `None` if the samples don't say it.
    pub session: Option<String>,
    pub from: UtcInstant,
    pub until: UtcInstant,
    /// The server can count a wait of this kind without saying whose it is.
    pub can_be_unnamed: bool,
}

impl CaseLink {
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.id)
    }

    /// An incident can't go on in itself.
    pub fn can_follow(&self, incident: &str) -> bool {
        self.is_valid() && self.id != incident
    }
}

impl SpokenFor {
    pub(super) fn is_valid(&self) -> bool {
        self.request.request.is_some() && self.request.is_valid() && self.from <= self.until && self.case.is_valid()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocking::{PollWatch, ShortWaits, WatchMark};
    use culprit_model::{Counter, NativeActivityIdentity};

    fn at(second: u32) -> UtcInstant {
        UtcInstant::parse(&format!("2026-12-26T07:00:{second:02}Z")).unwrap()
    }

    fn link(id: &str) -> CaseLink {
        CaseLink { id: id.repeat(64), first_seen_at: at(0), known_by: KnownBy::Name }
    }

    fn waited() -> SpokenFor {
        let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "since-seven".into() };
        let request = ActivityKey { session: named("60"), request: Some(named("1")), transaction: None };
        SpokenFor { request, from: at(1), until: at(1), case: link("a") }
    }

    #[test]
    fn an_incident_goes_on_in_another_one_with_a_real_id() {
        assert!(link("a").can_follow(&"b".repeat(64)));
        assert!(!link("a").can_follow(&"a".repeat(64)) && !link("ab").can_follow(&"b".repeat(64)));
    }

    #[test]
    fn only_requests_that_a_poll_saw_are_spoken_for_and_not_too_many() {
        assert!(waited().is_valid() && SpokenFor { until: at(2), ..waited() }.is_valid());
        let mut idle = waited();
        idle.request.request = None;
        let mut nameless = waited();
        nameless.request.session.id.clear();
        for wrong in [idle, nameless, SpokenFor { from: at(2), ..waited() }, SpokenFor { case: link("ab"), ..waited() }]
        {
            assert!(!wrong.is_valid(), "{wrong:?}");
        }
        let watch = |spoken_for| PollWatch {
            scope_id: "a".repeat(64),
            partition: crate::SourcePartition::Target,
            hides_its_start: false,
            at: at(1),
            reached: WatchMark { polls: 1, covered_ms: Counter::new(0) },
            ended: vec![],
            short: ShortWaits::default(),
            pausing: vec![],
            long: vec![],
            texts: vec![],
            spoken_for,
        };
        assert!(watch(vec![waited(); 64]).is_valid());
        assert!(!watch(vec![waited(); 65]).is_valid());
        assert!(!watch(vec![SpokenFor { case: link("ab"), ..waited() }]).is_valid());
    }
}
