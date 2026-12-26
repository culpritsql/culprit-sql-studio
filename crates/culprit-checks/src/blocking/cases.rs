//! One case for everybody who waits behind the same session, whoever of them a read sees.
use super::waits::{WaitGroup, Waits, is_still, waits_for_lock};
use culprit_model::ActivityKey;
use culprit_protocol::{
    ActivityCondition,
    activity::{ActivityLock, ActivityPoint, ActivitySession},
    blocking::WaitHead,
    collector_fleet::ActivityPolicy,
};
use std::collections::{BTreeMap, BTreeSet};

/// A case that was open before this read.
pub struct OpenCase<'c, Id> {
    pub id: Id,
    /// The request that it was opened with.
    pub request: &'c ActivityKey,
    /// `None` if nobody knew then whom that request waited for.
    pub head: Option<&'c WaitHead>,
    /// The request that showed it last.
    pub last_shown_by: Option<&'c ActivityKey>,
}

/// A group of waits, and the request that shows it in this read.
pub struct WaitCase<'a, Id, Row> {
    pub continues: Option<Id>,
    pub head: Option<WaitHead>,
    pub shown_by: &'a Row,
    /// Everybody who waits in the group, whoever waited longest first.
    pub waiting: Vec<&'a Row>,
}

impl<'a, S: ActivitySession, L: ActivityLock> Waits<'a, ActivityPoint<S, L>> {
    /// Whether this read shows that nobody waits behind `head` any more.
    pub fn exclude(&self, head: &WaitHead) -> bool {
        self.complete && !self.groups.iter().any(|group| group.may_wait_for(head))
    }

    /// Continues the case of each group, and opens one for a group that has none.
    pub fn cases<'c, Id>(
        &self,
        open: impl IntoIterator<Item = OpenCase<'c, Id>>,
    ) -> Vec<WaitCase<'a, Id, ActivityPoint<S, L>>> {
        let mut blockers = BTreeMap::new();
        let mut waiters = BTreeMap::new();
        for (at, group) in self.groups.iter().enumerate() {
            blockers.extend(group.blockers().map(|blocker| (&blocker.owner, (at, blocker))));
            waiters.extend(group.affected.iter().map(|row| (&row.key, (at, *row))));
        }
        let mut cases = Vec::new();
        let mut continued = BTreeSet::new();
        for case in open {
            let shown = match case.head.map(|head| (head, blockers.get(&head.owner))) {
                Some((head, Some((at, now)))) => {
                    let first = self.groups[*at].affected.first().filter(|_| is_still(head, now));
                    first.map(|row| (*at, *row))
                }
                // This read doesn't know whom they wait for. The request that showed the case last still waits.
                Some((_, None)) => {
                    let last = case.last_shown_by.and_then(|key| waiters.get(key)).copied();
                    last.filter(|(at, _)| self.groups[*at].heads().is_empty())
                }
                None => waiters.get(case.request).copied(),
            };
            if let Some((at, shown_by)) = shown {
                continued.insert(at);
                let waiting = self.groups[at].affected.clone();
                cases.push(WaitCase { continues: Some(case.id), head: case.head.cloned(), shown_by, waiting });
            }
        }
        for (_, group) in self.groups.iter().enumerate().filter(|(at, _)| !continued.contains(at)) {
            if let Some(&shown_by) = group.affected.first() {
                let head = group.heads().first().copied().cloned();
                cases.push(WaitCase { continues: None, head, shown_by, waiting: group.affected.clone() });
            }
        }
        cases
    }

    /// Whether the case of a group already says what this condition would open another one for.
    pub fn cover(&self, condition: ActivityCondition, row: &ActivityPoint<S, L>, policy: &ActivityPolicy) -> bool {
        match condition {
            ActivityCondition::Blocked => waits_for_lock(row),
            ActivityCondition::IdleBlocker => {
                let mut heads = self.groups.iter().flat_map(WaitGroup::heads);
                heads.any(|head| head.owner.session().as_ref() == Some(&row.key.session))
            }
            // It ran for long only because it waited.
            ActivityCondition::LongRunning => {
                let waited = row.wait.as_ref().filter(|_| waits_for_lock(row)).and_then(|wait| wait.elapsed_ms);
                let own = row.elapsed_ms.zip(waited).map(|(whole, waited)| whole.get().saturating_sub(waited.get()));
                let limit = policy.running_limit_ms(row.is_maintenance());
                own.is_some_and(|own| limit.is_none_or(|limit| own < u64::from(limit)))
            }
        }
    }
}

#[cfg(test)]
mod tests;
