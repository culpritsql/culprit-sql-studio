//! What the polls recorded of requests that run for long. `culprit-checks` decides what is too long.
use super::WatchMark;
use crate::activity::RunKey;
use culprit_model::{ActivityKey, Counter, UtcInstant, identity::valid_activity_label, workload::family::WorkExtent};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// So many requests that run for long can be recognized by the next poll.
pub const MAX_LONG_REQUESTS: usize = 64;
/// The polls can see a request run several procedures. So many of them are kept.
pub const MAX_RUN_KEYS: usize = 8;
/// So many runs of one case are listed. The others are only counted.
pub const MAX_LISTED_RUNS: usize = 32;

/// A request that has run for so long that it is worth remembering how long that was.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct LongRequest {
    pub request: ActivityKey,
    /// Everything that the polls saw it run and that can recognize another run.
    pub keys: Vec<RunKey>,
    /// The longest time that a poll saw, so it ran for at least that long.
    pub longest_ms: Counter,
    /// How much of it was spent waiting for a lock, as far as the polls saw it.
    pub locked_ms: Counter,
    pub seen_at: UtcInstant,
    /// What was known of earlier runs when a poll first saw one of its keys. This run doesn't change it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub usual: Option<UsualRun>,
    /// The one wait in which every poll has found it so far. `None` as soon as one of them found it otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub always_in: Option<SameWait>,
}

/// So many polls in a row found a request in this wait, and none found it in another one or at work.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SameWait {
    pub wait_type: String,
    pub polls: u32,
}

/// How long the same work took before.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct UsualRun {
    /// The longest of the earlier runs that say what is normal.
    pub longest_ms: Counter,
    /// `AtLeast` if only polls saw that run, because it went on after the last of them.
    pub extent: WorkExtent,
    pub of: UsualRunOf,
    /// From here on, a run takes far longer than any before it.
    pub limit_ms: u32,
}

/// Which earlier runs count.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum UsualRunOf {
    /// Those of the same work.
    Work,
    /// Requests of the same login and program that ran the same part at about this time of the day.
    CallerAtThisHour,
    /// The same, at any time, because it runs in most hours of the day.
    Caller,
}

/// Runs of the same work that all took too long.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct LongRuns {
    /// What recognizes another one of them. Empty if nobody can, and then the case is about one request.
    pub keys: Vec<RunKey>,
    /// What they were compared with when the case was opened. `None` if no earlier run was known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub usual: Option<UsualRun>,
    /// The newest at the end.
    pub runs: Vec<LongRun>,
    /// So many older ones don't fit in here.
    pub left_out: u32,
    /// Where the polls were when they last saw one of them take too long.
    pub last: WatchMark,
}

/// One request that took too long.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct LongRun {
    pub request: ActivityKey,
    /// The longest time that a poll saw, at `seen_at`. So it started that long before.
    pub longest_ms: Counter,
    pub seen_at: UtcInstant,
}

impl LongRuns {
    pub fn is_valid(&self) -> bool {
        self.keys.len() <= MAX_RUN_KEYS
            && self.keys.iter().all(RunKey::is_valid)
            && self.usual.as_ref().is_none_or(UsualRun::is_valid)
            && (1..=MAX_LISTED_RUNS).contains(&self.runs.len())
            && self.runs.iter().all(|run| run.request.is_valid() && run.request.request.is_some())
            && self.last.polls > 0
    }

    pub fn count(&self) -> u32 {
        u32::try_from(self.runs.len()).unwrap_or(u32::MAX).saturating_add(self.left_out)
    }

    /// Only a poll that sees one of them again changes the record, and it forgets none.
    pub fn may_become(&self, next: &Self, seen_again: bool) -> bool {
        if !seen_again {
            return self == next;
        }
        let is_kept = |run: &LongRun| {
            next.runs.iter().any(|other| other.request == run.request && other.longest_ms >= run.longest_ms)
        };
        let gone = self.runs.iter().filter(|run| !is_kept(run)).count();
        self.usual == next.usual
            && self.keys.iter().all(|key| next.keys.contains(key))
            && self.count() <= next.count()
            && u32::try_from(gone).is_ok_and(|gone| self.left_out.saturating_add(gone) <= next.left_out)
    }
}

impl LongRequest {
    pub fn is_valid(&self) -> bool {
        self.request.is_valid()
            && self.request.request.is_some()
            && self.keys.len() <= MAX_RUN_KEYS
            && self.keys.iter().all(RunKey::is_valid)
            && self.locked_ms <= self.longest_ms
            && self.always_in.as_ref().is_none_or(SameWait::is_valid)
            && self.usual.as_ref().is_none_or(UsualRun::is_valid)
    }
}

impl SameWait {
    fn is_valid(&self) -> bool {
        self.polls > 0 && valid_activity_label(&self.wait_type)
    }
}

impl UsualRun {
    fn is_valid(&self) -> bool {
        self.longest_ms.get() > 0 && self.limit_ms > 0
    }
}

#[cfg(test)]
pub(super) mod tests;
