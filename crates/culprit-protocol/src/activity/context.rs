//! Follow generation-qualified native owners without assigning a source or a complete population.

use super::{ActivityFrameEntry, ActivityFrameParticipant, ActivityIndex, ActivityWaitOwner};
use crate::{CollectionStop, MAX_BLOCKING_LOOKUPS, MAX_BLOCKING_PARTICIPANTS};
use culprit_model::{ActivityKey, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use ts_rs::TS;

pub const MAX_BLOCKING_DEPTH: u32 = 8;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum BlockingClosureStatus {
    NotRead,
    /// The bounded traversal finished. Hidden/ended owner contexts can still remain unresolved.
    Observed,
    LookupLimit,
    DepthLimit,
    ParticipantLimit,
    /// The focused native lock-resource/mode prefix or final blocker roster reached its separate evidence bound.
    LockEvidenceLimit,
}
impl BlockingClosureStatus {
    pub fn is_limited(self) -> bool {
        matches!(self, Self::LookupLimit | Self::DepthLimit | Self::ParticipantLimit | Self::LockEvidenceLimit)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct BlockingClosureDescription {
    pub status: BlockingClosureStatus,
    pub max_lookups: u32,
    pub max_depth: u32,
    pub max_participants: u32,
    /// At least so many more sessions belong to the chain. The answer stopped at a limit and has no row for them, but the
    /// server had named them by then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub missing: Option<u32>,
}

impl BlockingClosureDescription {
    pub fn is_valid(&self) -> bool {
        (1..=MAX_BLOCKING_LOOKUPS).contains(&self.max_lookups)
            && (1..=MAX_BLOCKING_DEPTH).contains(&self.max_depth)
            && (1..=MAX_BLOCKING_PARTICIPANTS).contains(&self.max_participants)
            && self.missing.is_none_or(|missing| missing > 0 && self.is_limited())
    }

    pub fn is_limited(&self) -> bool {
        self.status.is_limited()
    }
}

/// Acquisition selection only; the retained native frame and its coverage remain independent.
#[derive(Debug, PartialEq, Eq)]
pub struct BlockingContextSelection {
    pub keys: BTreeSet<ActivityKey>,
    pub closure: BlockingClosureDescription,
}

/// Follow only recorded native owners under the shared focused-reader bounds.
pub fn bounded_context_for<'a, Row: ActivityFrameParticipant + 'a>(
    rows: impl IntoIterator<Item = &'a Row>,
    roots: &BTreeSet<ActivityKey>,
    max_participants: u32,
) -> Result<BlockingContextSelection> {
    bounded_context_for_index(&ActivityIndex::new(rows)?, roots, max_participants)
}

pub fn bounded_context_for_index<Row: ActivityFrameEntry>(
    index: &ActivityIndex<'_, Row>,
    roots: &BTreeSet<ActivityKey>,
    max_participants: u32,
) -> Result<BlockingContextSelection> {
    if !(1..=MAX_BLOCKING_PARTICIPANTS).contains(&max_participants) {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(bounded(&roots.iter().cloned().collect::<Vec<_>>(), index, max_participants))
}

#[derive(Clone, Copy)]
enum ContextPolicy {
    AllObserved,
    FocusedBlocking { max_participants: u32 },
}
impl ContextPolicy {
    fn participant_refusal(self, depth: u32, participants: usize) -> Option<BlockingClosureStatus> {
        let Self::FocusedBlocking { max_participants } = self else { return None };
        if depth > MAX_BLOCKING_DEPTH {
            Some(BlockingClosureStatus::DepthLimit)
        } else if participants >= max_participants as usize {
            Some(BlockingClosureStatus::ParticipantLimit)
        } else {
            None
        }
    }
    fn lookup_refusal(self, lookups: usize) -> Option<BlockingClosureStatus> {
        (matches!(self, Self::FocusedBlocking { .. }) && lookups >= MAX_BLOCKING_LOOKUPS as usize)
            .then_some(BlockingClosureStatus::LookupLimit)
    }
}

pub fn all_observed<Row: ActivityFrameEntry>(
    roots: &[ActivityKey],
    index: &ActivityIndex<'_, Row>,
) -> BTreeSet<ActivityKey> {
    select(roots, index, ContextPolicy::AllObserved).0
}
fn bounded<Row: ActivityFrameEntry>(
    roots: &[ActivityKey],
    index: &ActivityIndex<'_, Row>,
    max_participants: u32,
) -> BlockingContextSelection {
    let (keys, status) = select(roots, index, ContextPolicy::FocusedBlocking { max_participants });
    BlockingContextSelection {
        keys,
        closure: BlockingClosureDescription {
            status,
            max_lookups: MAX_BLOCKING_LOOKUPS,
            max_depth: MAX_BLOCKING_DEPTH,
            max_participants,
            missing: None,
        },
    }
}
fn select<Row: ActivityFrameEntry>(
    roots: &[ActivityKey],
    index: &ActivityIndex<'_, Row>,
    policy: ContextPolicy,
) -> (BTreeSet<ActivityKey>, BlockingClosureStatus) {
    let mut pending: VecDeque<_> =
        roots.iter().filter(|key| index.by_key().contains_key(*key)).cloned().map(|key| (key, 0u32)).collect();
    let mut selected = BTreeSet::new();
    let mut looked_up = BTreeSet::new();
    let mut status = BlockingClosureStatus::Observed;
    while let Some((key, depth)) = pending.pop_front() {
        if selected.contains(&key) {
            continue;
        }
        // A new participant can arrive from an already-paid lookup. Lookup admission itself is below.
        if let Some(refusal) = policy.participant_refusal(depth, selected.len()) {
            if status == BlockingClosureStatus::Observed {
                status = refusal;
            }
            continue;
        }
        selected.insert(key.clone());
        let row = index.by_key()[&key];
        if !index.has_session_generation_authority(&row.activity_key().session) {
            continue;
        }
        for session in row.blocking_owners().iter().filter_map(ActivityWaitOwner::session) {
            if looked_up.contains(&session) {
                continue;
            }
            if let Some(refusal) = policy.lookup_refusal(looked_up.len()) {
                if status == BlockingClosureStatus::Observed {
                    status = refusal;
                }
                continue;
            }
            looked_up.insert(session.clone());
            for owner in index.by_session().get(&session).into_iter().flatten() {
                pending.push_back((owner.activity_key().clone(), depth.saturating_add(1)));
            }
        }
    }
    (selected, status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use BlockingClosureStatus::{DepthLimit, Observed, ParticipantLimit};

    fn closure(status: BlockingClosureStatus, missing: Option<u32>) -> BlockingClosureDescription {
        BlockingClosureDescription {
            status,
            max_lookups: MAX_BLOCKING_LOOKUPS,
            max_depth: MAX_BLOCKING_DEPTH,
            max_participants: MAX_BLOCKING_PARTICIPANTS,
            missing,
        }
    }

    #[test]
    fn only_a_chain_that_was_cut_off_can_miss_sessions_and_then_it_misses_at_least_one() {
        for (status, missing, is_valid) in [
            (Observed, None, true),
            (DepthLimit, None, true),
            (DepthLimit, Some(1), true),
            (ParticipantLimit, Some(900), true),
            (DepthLimit, Some(0), false),
            (Observed, Some(1), false),
            (Observed, Some(0), false),
        ] {
            assert_eq!(closure(status, missing).is_valid(), is_valid, "{status:?} {missing:?}");
        }
    }

    #[test]
    fn a_count_of_missing_sessions_excuses_no_wrong_limit() {
        for missing in [None, Some(1)] {
            let right = closure(DepthLimit, missing);
            for wrong in [
                BlockingClosureDescription { max_lookups: 0, ..right.clone() },
                BlockingClosureDescription { max_depth: MAX_BLOCKING_DEPTH + 1, ..right.clone() },
                BlockingClosureDescription { max_participants: 0, ..right.clone() },
            ] {
                assert!(!wrong.is_valid(), "{wrong:?}");
            }
        }
    }
}
