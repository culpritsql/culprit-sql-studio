//! One case for everybody who waits behind the same session, whoever of them a read sees.
use super::waits::{Counts, WaitEdge, WaitGroup, Waits, is_still, waited_ms, waits_for_lock};
use culprit_model::ActivityKey;
use culprit_protocol::{
    ActivityCondition, ActivityWaitOwner,
    activity::{ActivityLock, ActivityPoint, ActivitySession, CountedWaiters},
    blocking::WaitHead,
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
    /// How long before this read that was.
    pub last_shown_ms_ago: u64,
}

impl<Id> OpenCase<'_, Id> {
    /// Whether this request already waited when the case was shown last, because it showed the case itself or has waited
    /// at least since then.
    fn has_waited_before<S, L>(&self, row: &ActivityPoint<S, L>) -> bool {
        *self.request == row.key
            || self.last_shown_by == Some(&row.key)
            || waited_ms(row).is_some_and(|waited| waited.get() >= self.last_shown_ms_ago)
    }
}

/// A group of waits, and what shows it in this read.
pub struct WaitCase<'a, Id, Row> {
    pub continues: Option<Id>,
    pub head: Option<WaitHead>,
    /// The request that waited longest, or the session that they wait for if the read names none of them.
    pub shown_by: &'a Row,
    /// Everybody whom the read names as waiting in the group, whoever waited longest first.
    pub waiting: Vec<&'a Row>,
    /// How many wait, if the server counted them. They can be more than it named.
    pub counted: Option<CountedWaiters>,
}

impl<'a, S: ActivitySession, L: ActivityLock> Waits<'a, ActivityPoint<S, L>> {
    /// Whether this read shows that nobody waits behind the head of this case any more.
    ///
    /// Of a session out of sight the server says only the number, and another session can have the same one by now. So
    /// only those count who already waited when the case was shown last. Whoever waits for a session that the server has
    /// counted for is in that number, also if the read doesn't know for whom somebody else waits. If somebody can wait on a
    /// node that this read doesn't have, only the count of the head itself excludes that.
    pub fn exclude<Id>(&self, case: &OpenCase<'_, Id>) -> bool {
        let Some(head) = case.head else { return false };
        if let Some(session) = head.owner.session() {
            match &self.counts {
                Counts::OfEverybody => {
                    return !self.groups.iter().flat_map(WaitGroup::blockers).any(|now| is_still(head, now));
                }
                Counts::NobodyWaitsFor(sessions) if !sessions.contains(&session) => return false,
                Counts::NobodyWaitsFor(_) | Counts::NotNeeded => {}
            }
        }
        let may_go_on = |group: &WaitGroup<'_, ActivityPoint<S, L>>| match head.number() {
            Some(number) => group.edges.iter().any(|edge| {
                let is_unnamed = !edge.owner.is_some_and(ActivityWaitOwner::is_blocker);
                (is_unnamed || is_behind(edge, number)) && case.has_waited_before(edge.waiter)
            }),
            None => group.may_wait_for(head),
        };
        self.complete && !self.groups.iter().any(may_go_on)
    }

    /// The group in which somebody still waits behind the session with this number.
    fn behind<Id>(&self, number: &str, case: &OpenCase<'_, Id>) -> Option<(usize, &'a ActivityPoint<S, L>)> {
        let goes_on = |edge: &WaitEdge<'_, _>| is_behind(edge, number) && case.has_waited_before(edge.waiter);
        let at = self.groups.iter().position(|group| group.edges.iter().any(goes_on))?;
        Some((at, *self.groups[at].affected.first()?))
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
            let shown = match case.head {
                None => waiters.get(case.request).copied(),
                Some(head) => match (head.number(), blockers.get(&head.owner)) {
                    (Some(number), _) => self.behind(number, &case),
                    (None, Some((at, now))) => {
                        let shown_by = self.groups[*at].shown_by().filter(|_| is_still(head, now));
                        shown_by.map(|row| (*at, row))
                    }
                    // This read doesn't know whom they wait for. The request that showed the case last still waits.
                    (None, None) => {
                        let last = case.last_shown_by.and_then(|key| waiters.get(key)).copied();
                        last.filter(|(at, _)| self.groups[*at].heads().is_empty())
                    }
                },
            };
            if let Some((at, shown_by)) = shown {
                continued.insert(at);
                let group = &self.groups[at];
                let (waiting, counted) = (group.affected.clone(), group.counted());
                cases.push(WaitCase { continues: Some(case.id), head: case.head.cloned(), shown_by, waiting, counted });
            }
        }
        for (_, group) in self.groups.iter().enumerate().filter(|(at, _)| !continued.contains(at)) {
            if let Some(shown_by) = group.shown_by() {
                let head = group.heads().first().copied().cloned().or_else(|| group.out_of_sight());
                let (waiting, counted) = (group.affected.clone(), group.counted());
                cases.push(WaitCase { continues: None, head, shown_by, waiting, counted });
            }
        }
        cases
    }

    /// Whether the case of a group already says what this condition would open another one for.
    pub fn cover(
        &self,
        condition: ActivityCondition,
        row: &ActivityPoint<S, L>,
        running_limit_ms: Option<u32>,
    ) -> bool {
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
                own.is_some_and(|own| running_limit_ms.is_none_or(|limit| own < u64::from(limit)))
            }
        }
    }
}

fn is_behind<Row>(edge: &WaitEdge<'_, Row>, number: &str) -> bool {
    matches!(edge.owner, Some(ActivityWaitOwner::Session { id, .. }) if id == number)
}

#[cfg(test)]
mod tests;
