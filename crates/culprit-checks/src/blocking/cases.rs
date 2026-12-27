//! One case for everybody who waits behind the same session, whoever of them a read sees.
use super::waits::{Counts, WaitEdge, WaitGroup, Waits, is_still, waited_ms, waits_for_lock};
use culprit_model::{ActivityKey, OriginalDigest, UtcInstant};
use culprit_protocol::{
    ActivityCondition, ActivityWaitOwner,
    activity::{ActivityLock, ActivityPoint, ActivitySession, CountedWaiters},
    blocking::{SeenQueue, WaitHead},
};
use std::cmp::Reverse;
use std::collections::BTreeMap;

/// So many cases may be open at once that are only about one request each, because nobody knows for whom or for what it
/// waits. With more of them, they most likely wait for the same. The number is chosen, not measured.
const MAX_CASES_ABOUT_ONE_WAITER: usize = 5;

/// A case that was open before this read.
pub struct OpenCase<'c, Id> {
    pub id: Id,
    /// The request that it was opened with.
    pub request: &'c ActivityKey,
    /// `None` if nobody knew then whom that request waited for.
    pub head: Option<&'c WaitHead>,
    /// What the reads since then found out about such a case.
    pub queue: Option<&'c SeenQueue>,
    pub first_seen_at: &'c UtcInstant,
    /// The request that showed it last.
    pub last_shown_by: Option<&'c ActivityKey>,
    /// How long before this read that was.
    pub last_shown_ms_ago: u64,
}

impl<'c, Id> OpenCase<'c, Id> {
    /// Whom they wait for, as the first read that knew it says.
    fn known_head(&self) -> Option<&'c WaitHead> {
        self.head.or_else(|| self.queue?.head.as_ref())
    }

    /// Whether it is about this one request, because no read knew for whom or for what it waits.
    fn is_about_one_waiter(&self) -> bool {
        self.head.is_none() && self.queue.is_none()
    }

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
    /// What a later read recognizes the group by, if the case began without a known head.
    pub queue: Option<SeenQueue>,
    /// Other open cases that turned out to be about the same group. They began without a known head too, and go on in this
    /// one.
    pub joined: Vec<Id>,
}

impl<'a, S: ActivitySession, L: ActivityLock> Waits<'a, ActivityPoint<S, L>> {
    /// Whether this read shows that nobody waits behind the head of this case any more.
    ///
    /// Of a session out of sight the server says only the number, and another session can have the same one by now. So
    /// only those count who already waited when the case was shown last. Whoever waits for a session that the server has
    /// counted for is in that number, also if the read doesn't know for whom somebody else waits. If somebody can wait on a
    /// node that this read doesn't have, only the count of the head itself excludes that.
    pub fn exclude<Id>(&self, case: &OpenCase<'_, Id>) -> bool {
        let is_behind_a_known_head = |head| self.exclude_head(case, head);
        // As long as the request that opened such a case waits, the case goes on, whoever has the lock by now.
        let opener_waits = || self.groups.iter().any(|group| group.affected.iter().any(|row| row.key == *case.request));
        match (case.head, case.known_head()) {
            (Some(head), _) => is_behind_a_known_head(head),
            (None, Some(head)) => is_behind_a_known_head(head) && !opener_waits(),
            (None, None) => {
                let lock = case.queue.and_then(|queue| queue.lock_digest.as_ref());
                let may_go_on = |group: &WaitGroup<'_, ActivityPoint<S, L>>| {
                    lock.is_none_or(|lock| group.may_still_wait_for(lock) || group.waits_like(lock))
                };
                // The others can wait on a node that this read doesn't have.
                let sees_every_node = !matches!(self.counts, Counts::NobodyWaitsFor(_));
                self.complete && sees_every_node && !opener_waits() && !self.groups.iter().any(may_go_on)
            }
        }
    }

    /// Whether this read shows the group of this case, so that another case of the same group can speak for it.
    pub fn show<Id>(&self, case: &OpenCase<'_, Id>) -> bool {
        self.complete && self.shown(case, &Places::of(self)).is_some()
    }

    fn exclude_head<Id>(&self, case: &OpenCase<'_, Id>, head: &WaitHead) -> bool {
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

    /// Whether one of those of whom nobody knows for what they wait can have waited already when this case was shown last.
    /// Only a read that sees everybody shows that they all came later.
    fn has_somebody_unnamed_from<Id>(&self, case: &OpenCase<'_, Id>) -> bool {
        let unnamed = self.groups.iter().filter(|group| group.is_about_one_waiter());
        let mut waiting = unnamed.flat_map(|group| &group.affected);
        !self.complete || waiting.any(|row| waited_ms(row).is_none() || case.has_waited_before(row))
    }

    /// Continues the case of each group, and opens one for a group that has none.
    ///
    /// Several cases that began without a known head can turn out to be about the same group. The oldest goes on then, and
    /// `joined` has the others.
    pub fn cases<'c, Id>(
        &self,
        open: impl IntoIterator<Item = OpenCase<'c, Id>>,
    ) -> Vec<WaitCase<'a, Id, ActivityPoint<S, L>>> {
        let places = Places::of(self);
        let mut open: Vec<_> = open.into_iter().collect();
        open.sort_by_key(|case| (case.head.is_none(), case.first_seen_at));
        let about_one = open.iter().filter(|case| case.is_about_one_waiter()).count();
        let mut cases: Vec<WaitCase<'a, Id, ActivityPoint<S, L>>> = Vec::new();
        let mut continued = BTreeMap::new();
        let mut missing = Vec::new();
        // Whoever waits for something unknown can belong to a case whose queue this read doesn't recognize any more.
        let mut may_be_theirs = false;
        // The locks of the cases about which this read found out nothing new.
        let mut still_unknown = Vec::new();
        for case in open {
            let shown = self.shown(&case, &places);
            let lock = case.queue.and_then(|queue| queue.lock_digest.as_ref());
            let knows_no_more =
                |lock: &&OriginalDigest| shown.is_none_or(|(at, _)| self.groups[at].may_still_wait_for(lock));
            still_unknown.extend(lock.filter(knows_no_more));
            may_be_theirs |= !case.is_about_one_waiter()
                && match shown {
                    Some((at, _)) => self.groups[at].is_about_one_waiter(),
                    None => !self.exclude(&case) && self.has_somebody_unnamed_from(&case),
                };
            let Some((at, shown_by)) = shown else {
                missing.push(case);
                continue;
            };
            match continued.get(&at) {
                // Only a read that sees everybody can end the case of the others.
                Some(place) if case.head.is_none() && self.complete => {
                    let known: &mut WaitCase<'a, Id, _> = &mut cases[*place];
                    known.joined.push(case.id);
                }
                _ => {
                    continued.entry(at).or_insert(cases.len());
                    cases.push(self.goes_on(case, at, shown_by));
                }
            }
        }
        for (case, at) in self.behind_a_count(missing, |at| continued.contains_key(&at)) {
            continued.insert(at, cases.len());
            let shown_by = self.groups[at].shown_by();
            cases.extend(case.zip(shown_by).map(|(case, shown_by)| self.goes_on(case, at, shown_by)));
        }
        let new = || self.groups.iter().enumerate().filter(|(at, _)| !continued.contains_key(at));
        // Whoever waited longest comes first.
        let mut alone: Vec<_> = new().filter(|(_, group)| group.is_about_one_waiter()).collect();
        alone.sort_by_key(|(at, group)| (Reverse(group.affected.first().and_then(|row| waited_ms(row))), *at));
        let room = if may_be_theirs { 0 } else { MAX_CASES_ABOUT_ONE_WAITER.saturating_sub(about_one) };
        let too_many = alone.split_off(alone.len().min(room));
        for (at, group) in new() {
            let Some(shown_by) = group.shown_by() else { continue };
            if too_many.iter().any(|(other, _)| *other == at) {
                continue;
            }
            let head = group.known_head();
            // The server lists some of these locks by now, and they can be the ones that others have waited for since before.
            if head.is_none() && still_unknown.iter().any(|lock| group.waits_like(lock)) {
                continue;
            }
            let queue = if head.is_none() { group.recognized_by(None) } else { None };
            let (waiting, counted) = (group.affected.clone(), group.counted());
            cases.push(WaitCase { continues: None, head, shown_by, waiting, counted, queue, joined: Vec::new() });
        }
        cases
    }

    /// The cases that go on although nobody of them can be recognized, because one of the two reads only has the server's
    /// count of those who wait. Each comes with its group. A group without a case can belong to several of `missing`, and
    /// nobody knows to which.
    fn behind_a_count<'c, Id>(
        &self,
        missing: Vec<OpenCase<'c, Id>>,
        is_taken: impl Fn(usize) -> bool,
    ) -> Vec<(Option<OpenCase<'c, Id>>, usize)> {
        let mut found = Vec::new();
        let (mut counted, mut named): (Vec<_>, Vec<_>) =
            missing.into_iter().partition(|case| case.queue.is_some_and(|queue| queue.only_counted));
        let left = || (0..self.groups.len()).filter(|at| !is_taken(*at));
        // Most of those whom the server counted are in the biggest group now.
        let biggest = left().max_by_key(|at| (self.groups[*at].waiters(), Reverse(*at)));
        if let Some(at) = biggest.filter(|_| !counted.is_empty()) {
            found.push((Some(counted.remove(0)), at));
        }
        let only_counted = left().find(|at| self.groups[*at].stands_for_all.is_some());
        if let Some(at) = only_counted.filter(|at| found.iter().all(|(_, taken)| taken != at)) {
            // Those that the last read showed are the ones that can go on in the count.
            let last = named.iter().map(|case| case.last_shown_ms_ago).min();
            named.retain(|case| Some(case.last_shown_ms_ago) == last);
            match named.len() {
                0 => {}
                1 => found.push((named.pop(), at)),
                _ => found.push((None, at)),
            }
        }
        found
    }

    /// The group in which a case goes on, and the request or the session that shows it there.
    fn shown<Id>(
        &self,
        case: &OpenCase<'_, Id>,
        places: &Places<'_, 'a, ActivityPoint<S, L>>,
    ) -> Option<(usize, &'a ActivityPoint<S, L>)> {
        let first = case.head.is_none().then(|| places.waiters.get(case.request).copied()).flatten();
        let Some(head) = case.known_head() else { return first.or_else(|| self.unnamed(case, places)) };
        first.or_else(|| match (head.number(), places.blockers.get(&head.owner)) {
            (Some(number), _) => self.behind(number, case),
            (None, Some((at, now))) => {
                let shown_by = self.groups[*at].shown_by().filter(|_| is_still(head, now));
                shown_by.map(|row| (*at, row))
            }
            // This read doesn't know whom they wait for.
            (None, None) => self.unnamed(case, places),
        })
    }

    /// The group without a known head in which the request that showed the case last still waits, or which waits for the
    /// same lock. If the server didn't list that lock then, it's the group that it can be now.
    fn unnamed<Id>(
        &self,
        case: &OpenCase<'_, Id>,
        places: &Places<'_, 'a, ActivityPoint<S, L>>,
    ) -> Option<(usize, &'a ActivityPoint<S, L>)> {
        let last = case.last_shown_by.and_then(|key| places.waiters.get(key)).copied();
        let lock = case.queue.and_then(|queue| queue.lock_digest.as_ref());
        let same_lock = |lock: &OriginalDigest| {
            let at = self.groups.iter().position(|group| group.lock().as_ref() == Some(lock))?;
            Some((at, self.groups[at].shown_by()?))
        };
        // The server lists such locks by now. Most of those who waited are in the biggest group, and it can have a head.
        let listed_since = |lock: &OriginalDigest| {
            let groups = self.groups.iter().enumerate().filter(|(_, group)| group.waits_like(lock));
            let rank = |group: &WaitGroup<'_, _>| (group.waiters(), !group.heads().is_empty());
            let (at, group) = groups.max_by_key(|(at, group)| (rank(group), Reverse(*at)))?;
            Some((at, group.shown_by()?))
        };
        let unnamed = last.or_else(|| same_lock(lock?)).filter(|(at, _)| self.groups[*at].heads().is_empty());
        unnamed.or_else(|| listed_since(lock?))
    }

    fn goes_on<Id>(
        &self,
        case: OpenCase<'_, Id>,
        at: usize,
        shown_by: &'a ActivityPoint<S, L>,
    ) -> WaitCase<'a, Id, ActivityPoint<S, L>> {
        let group = &self.groups[at];
        let queue = if case.head.is_none() { group.recognized_by(case.queue) } else { None };
        let (waiting, counted) = (group.affected.clone(), group.counted());
        let head = case.head.cloned();
        WaitCase { continues: Some(case.id), head, shown_by, waiting, counted, queue, joined: Vec::new() }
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
            // It ran for long only because it waited. If nobody knows how long it waited, a read after the wait says it.
            ActivityCondition::LongRunning => {
                let wait = row.wait.as_ref().filter(|_| waits_for_lock(row));
                let is_in_a_group =
                    || self.groups.iter().any(|group| group.affected.iter().any(|one| one.key == row.key));
                wait.zip(row.elapsed_ms).is_some_and(|(wait, whole)| match wait.elapsed_ms {
                    Some(waited) => {
                        let own = whole.get().saturating_sub(waited.get());
                        running_limit_ms.is_none_or(|limit| own < u64::from(limit))
                    }
                    None => is_in_a_group(),
                })
            }
        }
    }
}

/// Where each session of a read stands.
struct Places<'g, 'a, Row> {
    blockers: BTreeMap<&'g ActivityWaitOwner, (usize, &'g WaitHead)>,
    waiters: BTreeMap<&'a ActivityKey, (usize, &'a Row)>,
}

impl<'g, 'a, S: ActivitySession, L: ActivityLock> Places<'g, 'a, ActivityPoint<S, L>> {
    fn of(waits: &'g Waits<'a, ActivityPoint<S, L>>) -> Self {
        let mut places = Self { blockers: BTreeMap::new(), waiters: BTreeMap::new() };
        for (at, group) in waits.groups.iter().enumerate() {
            places.blockers.extend(group.blockers().map(|blocker| (&blocker.owner, (at, blocker))));
            places.waiters.extend(group.affected.iter().map(|row| (&row.key, (at, *row))));
        }
        places
    }
}

fn is_behind<Row>(edge: &WaitEdge<'_, Row>, number: &str) -> bool {
    matches!(edge.owner, Some(ActivityWaitOwner::Session { id, .. }) if id == number)
}

#[cfg(test)]
mod tests;
