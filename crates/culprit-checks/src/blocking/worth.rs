//! Whether what the polls saw of a wait is worth a case.
//!
//! One poll sees a single moment. Three things need a second poll: many sessions that wait at once, each for
//! milliseconds, a wait whose time the server doesn't measure, and a request that stands still. Two polls that saw a wait
//! are no proof that it went on all the time between them.
use super::{
    lasting::{Judged, TwoPolls, unmeasured},
    recurring::{QUIET_MS, SharedWait, is_normal_for_a_moment},
    standing_still::asks_whether_it_stands_still,
    waits::waited_ms,
};
use crate::case::of_waiting;
use culprit_check_kit::incident_limit::{IncidentLimit, Trouble, WaitExtent};
use culprit_model::{ActivityKey, Counter, UtcInstant, identity::NativeActivityIdentity};
use culprit_protocol::{
    activity::{ActivityPoint, CountedWaiters},
    blocking::{PollWatch, WaitCrowd},
    diagnostic_revision::Recorded,
};
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// A recorded read comes every five minutes, and less often if the collector has many databases to read. Whatever two
/// reads in a row show within an hour goes on. The hour is chosen, not measured.
const NEXT_READ_MS: u64 = 60 * 60 * 1_000;

/// Those who wait together, as far as a limit asks for them.
#[derive(Clone, Debug, Default)]
pub struct Waiting<'a> {
    sessions: BTreeSet<&'a NativeActivityIdentity>,
    /// The server can count more of them than it names.
    counted: u32,
    longest: Option<Counter>,
    seen_twice: bool,
}

/// What two polls recognize a count without names by. A poll has only one.
const ONLY_COUNTED: &str = "sessions that the server only counted";

impl<'a> Waiting<'a> {
    /// The server counted those who wait, and the read has none of them.
    fn only_counted(&self) -> bool {
        self.sessions.is_empty() && self.counted > 0
    }

    /// `waited` is `None` if the server measures no time.
    pub fn one(key: &'a ActivityKey, waited: Option<Counter>) -> Self {
        Self { sessions: BTreeSet::from([&key.session]), longest: waited, ..Self::default() }
    }

    fn all<S, L>(
        rows: &[&'a ActivityPoint<S, L>],
        counted: Option<CountedWaiters>,
        judge: impl Fn(&ActivityPoint<S, L>) -> Judged,
    ) -> Self {
        let mut all = counted.map_or_else(Self::default, |waiters| Self {
            counted: waiters.at_least,
            longest: waiters.longest_ms,
            ..Self::default()
        });
        for row in rows {
            let judged = judge(row);
            all.join(&Self { seen_twice: judged.seen_twice, ..Self::one(&row.key, judged.waited) });
        }
        all
    }

    fn join(&mut self, others: &Self) {
        self.sessions.extend(&others.sessions);
        self.counted = self.counted.max(others.counted);
        self.longest = self.longest.max(others.longest);
        self.seen_twice |= others.seen_twice;
    }

    fn extent(&self, crowded_before: bool) -> WaitExtent {
        WaitExtent {
            sessions: u32::try_from(self.sessions.len()).unwrap_or(u32::MAX).max(self.counted),
            longest: self.longest,
            seen_twice: self.seen_twice,
            crowded_before,
        }
    }
}

/// One trouble that a poll or a follow-up read saw.
pub struct Candidate<'a, Wait> {
    pub wait: &'a Wait,
    pub waiting: Waiting<'a>,
    /// It already has a case, which goes on below the limit.
    pub is_open: bool,
}

impl<Wait: Trouble> Candidate<'_, Wait> {
    /// What it has in common with others in the same trouble.
    fn shared_trouble(&self) -> Option<Cow<'_, str>> {
        self.wait.shared_trouble().or_else(|| self.waiting.only_counted().then_some(Cow::Borrowed(ONLY_COUNTED)))
    }
}

/// What a poll or a follow-up read has to do with the troubles that it saw.
#[derive(Debug, Default, PartialEq)]
pub struct Worth {
    /// The places of those that have an open case or are worth one.
    pub cases: BTreeSet<usize>,
    /// What many sessions wait for at once. The next poll has to see that again before it is worth a case.
    crowds: BTreeSet<String>,
}

/// `crowds` are those that the complete poll before saw.
///
/// If many have the same trouble at once, the one that waited longest opens a case for all of them. What stays below its
/// limit opens none.
pub fn worth_opening<Wait: Trouble>(seen: &[Candidate<'_, Wait>], crowds: &BTreeSet<&str>) -> Worth {
    let mut together: BTreeMap<Cow<'_, str>, Waiting<'_>> = BTreeMap::new();
    let mut covered = BTreeSet::new();
    for one in seen {
        if let Some(trouble) = one.shared_trouble() {
            together.entry(trouble.clone()).or_default().join(&one.waiting);
            if one.is_open {
                covered.insert(trouble);
            }
        }
    }
    let mut order: Vec<_> = seen.iter().enumerate().collect();
    order.sort_by_key(|(_, one)| Reverse(one.waiting.longest));
    let mut worth = Worth::default();
    for (at, one) in order {
        let limit = match one.wait.declared().limit {
            IncidentLimit::Wait(limit) if !one.is_open => limit,
            _ => {
                worth.cases.insert(at);
                continue;
            }
        };
        let trouble = one.shared_trouble();
        let everybody = trouble.as_ref().and_then(|trouble| together.get(trouble)).unwrap_or(&one.waiting);
        let extent = everybody.extent(trouble.as_ref().is_some_and(|trouble| crowds.contains(&**trouble)));
        match trouble {
            Some(trouble) if limit.is_reached_by(extent) => {
                if covered.insert(trouble) {
                    worth.cases.insert(at);
                }
            }
            Some(trouble) if limit.is_crowd(extent.sessions) => {
                worth.crowds.insert(trouble.into_owned());
            }
            None if limit.is_reached_by(extent) => {
                worth.cases.insert(at);
            }
            _ => {}
        }
    }
    worth
}

/// The waits of one poll.
pub struct Sorted<Wait> {
    /// They have an open case or are worth one. The worst come first, as in every list of answers.
    pub cases: Vec<Wait>,
    /// In the order in which the poll has them.
    pub others: Vec<Wait>,
}

/// Which waits of one poll have an open case or are worth one. `watch` keeps what the next poll needs to recognize the
/// others. `is_open` says that a case goes on with these even below its limit.
///
/// An incomplete poll neither confirms that many still wait nor shows that they don't, unless the server itself counted
/// them. Requests that stand still open no
/// case if others of this poll already name the session of each of them as one that others wait for, which `names` says.
pub fn worth_a_case<'a, Wait: Trouble, S, L>(
    seen: Vec<SharedWait<'a, Wait, ActivityPoint<S, L>>>,
    is_open: impl Fn(&SharedWait<'a, Wait, ActivityPoint<S, L>>) -> bool,
    names: impl Fn(&SharedWait<'a, Wait, ActivityPoint<S, L>>, &ActivityPoint<S, L>) -> bool,
    sees_every_waiter: bool,
    polls: TwoPolls<'_>,
    watch: &mut PollWatch,
) -> Sorted<SharedWait<'a, Wait, ActivityPoint<S, L>>> {
    let at = watch.at.clone();
    let last = polls.before.map(|last| &last.at);
    let counts = |crowd: &WaitCrowd| sees_every_waiter || crowd.trouble == ONLY_COUNTED;
    // Other incomplete polls in between leave the crowds as they were.
    let in_a_row = |crowd: &&WaitCrowd| counts(crowd) && (crowd.trouble != ONLY_COUNTED || Some(&crowd.at) == last);
    let crowds = polls.before.map(|last| last.short.crowds.iter()).into_iter().flatten().filter(in_a_row);
    let crowds =
        crowds.filter(|crowd| is_shortly_before(crowd, &at, QUIET_MS)).map(|crowd| crowd.trouble.as_str()).collect();
    let judge = |wait: &Wait, row: &ActivityPoint<S, L>| polls.judge(row, wait.declared().limit);
    let candidates = seen.iter().map(|one| Candidate {
        wait: &one.wait,
        waiting: Waiting::all(&one.waiting, one.counted, |row| judge(&one.wait, row)),
        is_open: is_open(one),
    });
    let candidates = candidates.collect::<Vec<_>>();
    let worth = worth_opening(&candidates, &crowds);
    let opens_by_its_work = |at: &usize| {
        let (wait, shown_by) = (&seen[*at].wait, seen[*at].shown_by);
        let asks_for_it = asks_whether_it_stands_still(wait.declared().limit).is_some();
        !candidates[*at].is_open && asks_for_it && judge(wait, shown_by).waited.is_none()
    };
    let (by_their_work, others): (Vec<_>, Vec<_>) = worth.cases.iter().copied().partition(opens_by_its_work);
    let is_named = |row: &ActivityPoint<S, L>| others.iter().any(|other| names(&seen[*other], row));
    let says_more = |at: &usize| {
        let one = &seen[*at];
        one.waiting.iter().any(|row| judge(&one.wait, row).seen_twice && !is_named(row))
    };
    let cases: BTreeSet<_> = by_their_work.into_iter().filter(says_more).chain(others.iter().copied()).collect();
    let crowds = worth.crowds.into_iter().map(|trouble| WaitCrowd { trouble, at: at.clone() });
    crowds.filter(counts).for_each(|crowd| watch.short.remember_crowd(crowd));
    let mut sorted = Sorted { cases: Vec::new(), others: Vec::new() };
    for (at, one) in seen.into_iter().enumerate() {
        if cases.contains(&at) { sorted.cases.push(one) } else { sorted.others.push(one) }
    }
    sorted.cases.sort_by(|one, other| how_bad(other).total_cmp(&how_bad(one)));
    // An open case that goes on only with somebody who has reached the limit needs to recognize them too.
    let has_to_reach_it_again = |wait: &Wait| wait.contended().as_ref().is_some_and(is_normal_for_a_moment);
    let of_a_case = in_turns(&sorted.cases).filter(|(wait, _)| has_to_reach_it_again(wait));
    for (wait, row) in in_turns(&sorted.others).chain(of_a_case) {
        if asks_whether_it_stands_still(wait.declared().limit).is_some() {
            judge(wait, row).still.into_iter().for_each(|still| watch.short.remember_still(still));
        } else if let Some(wait) = unmeasured(row) {
            watch.short.remember_unmeasured(wait);
        }
    }
    sorted
}

/// The time that all of them have waited, as an answer about them adds it up.
fn how_bad<Wait, S, L>(one: &SharedWait<'_, Wait, ActivityPoint<S, L>>) -> f64 {
    let own = one.waiting.iter().filter_map(|row| waited_ms(row)).map(Counter::get).reduce(u64::saturating_add);
    let counted = one.counted.and_then(|waiters| waiters.longest_ms).map(Counter::get);
    of_waiting(own.max(counted))
}

/// First one of each group, then a second one of each, so that a large group leaves room for the others.
fn in_turns<'g, 'a, Wait, Row>(groups: &'g [SharedWait<'a, Wait, Row>]) -> impl Iterator<Item = (&'g Wait, &'a Row)> {
    let turns = groups.iter().map(|group| group.waiting.len()).max().unwrap_or_default();
    (0..turns)
        .flat_map(move |turn| groups.iter().filter_map(move |group| Some((&group.wait, *group.waiting.get(turn)?))))
}

/// Whether `crowd` was seen before `at`, and less than `within_ms` before it.
fn is_shortly_before(crowd: &WaitCrowd, at: &UtcInstant, within_ms: u64) -> bool {
    u64::try_from((at.datetime() - crowd.at.datetime()).num_milliseconds())
        .is_ok_and(|age| (1..within_ms).contains(&age))
}

/// Whether the last complete read of `scope` showed this crowd too. The polls see other waits, so they neither confirm nor
/// clear it.
pub fn was_recorded_before(recorded: &[Recorded], scope: &str, trouble: &str, at: &UtcInstant) -> bool {
    recorded.iter().filter_map(Recorded::crowd).any(|one| {
        one.scope == scope && one.crowd.trouble == trouble && is_shortly_before(&one.crowd, at, NEXT_READ_MS)
    })
}

#[cfg(test)]
mod tests;
