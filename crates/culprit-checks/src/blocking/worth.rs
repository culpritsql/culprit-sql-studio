//! Whether what the polls saw of a wait is worth a case.
//!
//! One poll sees a single moment. Three things need a second poll: many sessions that wait at once, each for
//! milliseconds, a wait whose time the server doesn't measure, and a request that stands still. Two polls that saw a wait
//! are no proof that it went on all the time between them.
use super::{
    recurring::{QUIET_MS, SharedWait},
    standing_still::{Stillness, stillness},
    waits::waited_ms,
};
use culprit_check_kit::incident_limit::{IncidentLimit, Trouble, WaitExtent};
use culprit_model::{ActivityKey, Counter, UtcInstant, identity::NativeActivityIdentity};
use culprit_protocol::{
    activity::{ActivityPoint, CountedWaiters},
    blocking::{PollWatch, RecordedCrowd, UnmeasuredWait, WaitCrowd},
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

impl<'a> Waiting<'a> {
    /// `waited` is `None` if the server measures no time.
    pub fn one(key: &'a ActivityKey, waited: Option<Counter>) -> Self {
        Self { sessions: BTreeSet::from([&key.session]), longest: waited, ..Self::default() }
    }

    /// `before` is what the last poll left behind. `still` says it of a request whose own work decides.
    fn all<S, L>(
        rows: &[&'a ActivityPoint<S, L>],
        counted: Option<CountedWaiters>,
        before: Option<&PollWatch>,
        still: impl Fn(&ActivityPoint<S, L>) -> Option<Stillness>,
    ) -> Self {
        let mut all = counted.map_or_else(Self::default, |waiters| Self {
            counted: waiters.at_least,
            longest: waiters.longest_ms,
            ..Self::default()
        });
        for row in rows {
            if let Some(still) = still(row) {
                all.join(&Self { seen_twice: still.is_long, ..Self::one(&row.key, None) });
                continue;
            }
            let again =
                unmeasured(row).is_some_and(|wait| before.is_some_and(|last| last.short.unmeasured.contains(&wait)));
            all.join(&Self { seen_twice: again, ..Self::one(&row.key, waited_ms(row)) });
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
        if let Some(trouble) = one.wait.shared_trouble() {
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
        let limit = match one.wait.incident_limit() {
            Some(IncidentLimit::Wait(limit)) if !one.is_open => limit,
            _ => {
                worth.cases.insert(at);
                continue;
            }
        };
        let trouble = one.wait.shared_trouble();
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

/// The waits of one poll, each list in the order in which the poll has them.
pub struct Sorted<Wait> {
    /// They have an open case or are worth one.
    pub cases: Vec<Wait>,
    pub others: Vec<Wait>,
}

/// Which waits of one poll have an open case or are worth one. `watch` keeps what the next poll needs to recognize the
/// others.
///
/// An incomplete poll neither confirms that many still wait nor shows that they don't. A request that stands still opens
/// no case if another one of this poll already names its session as the one that others wait for, which `names` says.
pub fn worth_a_case<'a, Wait: Trouble, S, L>(
    seen: Vec<SharedWait<'a, Wait, ActivityPoint<S, L>>>,
    is_open: impl Fn(&Wait) -> bool,
    names: impl Fn(&SharedWait<'a, Wait, ActivityPoint<S, L>>, &ActivityPoint<S, L>) -> bool,
    sees_every_waiter: bool,
    before: Option<&PollWatch>,
    watch: &mut PollWatch,
) -> Sorted<SharedWait<'a, Wait, ActivityPoint<S, L>>> {
    let before = before.filter(|last| last.scope_id == watch.scope_id && last.at < watch.at);
    let crowds = before.filter(|_| sees_every_waiter).map(|last| last.short.crowds.iter()).into_iter().flatten();
    let crowds = crowds
        .filter(|crowd| is_shortly_before(crowd, &watch.at, QUIET_MS))
        .map(|crowd| crowd.trouble.as_str())
        .collect();
    let at = watch.at.clone();
    let still = |wait: &Wait, row: &ActivityPoint<S, L>| stillness(row, wait.incident_limit(), before, &at);
    let candidates = seen.iter().map(|one| Candidate {
        wait: &one.wait,
        waiting: Waiting::all(&one.waiting, one.counted, before, |row| still(&one.wait, row)),
        is_open: is_open(&one.wait),
    });
    let worth = worth_opening(&candidates.collect::<Vec<_>>(), &crowds);
    let opens_by_its_work = |at: usize| !is_open(&seen[at].wait) && still(&seen[at].wait, seen[at].shown_by).is_some();
    let is_named = |at: usize| {
        let mut others = worth.cases.iter().copied().filter(|other| !opens_by_its_work(*other));
        opens_by_its_work(at) && others.any(|other| names(&seen[other], seen[at].shown_by))
    };
    let cases: BTreeSet<_> = worth.cases.iter().copied().filter(|at| !is_named(*at)).collect();
    if sees_every_waiter {
        for trouble in worth.crowds {
            watch.short.remember_crowd(WaitCrowd { trouble, at: watch.at.clone() });
        }
    }
    let mut sorted = Sorted { cases: Vec::new(), others: Vec::new() };
    for (at, one) in seen.into_iter().enumerate() {
        if cases.contains(&at) { sorted.cases.push(one) } else { sorted.others.push(one) }
    }
    for wait in sorted.others.iter().flat_map(|one| &one.waiting).filter_map(|row| unmeasured(row)) {
        watch.short.remember_unmeasured(wait);
    }
    for one in &sorted.others {
        for request in one.waiting.iter().filter_map(|row| still(&one.wait, row)) {
            watch.short.remember_still(request.request);
        }
    }
    sorted
}

/// Whether `crowd` was seen before `at`, and less than `within_ms` before it.
fn is_shortly_before(crowd: &WaitCrowd, at: &UtcInstant, within_ms: u64) -> bool {
    u64::try_from((at.datetime() - crowd.at.datetime()).num_milliseconds())
        .is_ok_and(|age| (1..within_ms).contains(&age))
}

/// Whether the last complete read of `scope` showed this crowd too. The polls see other waits, so they neither confirm nor
/// clear it.
pub fn was_recorded_before(recorded: &[RecordedCrowd], scope: &str, trouble: &str, at: &UtcInstant) -> bool {
    recorded.iter().any(|one| {
        one.scope == scope && one.crowd.trouble == trouble && is_shortly_before(&one.crowd, at, NEXT_READ_MS)
    })
}

/// What the next poll needs to recognize this wait. `None` if its time was measured, because then only that counts.
fn unmeasured<S, L>(row: &ActivityPoint<S, L>) -> Option<UnmeasuredWait> {
    let wait = row.request_wait().filter(|wait| wait.elapsed_ms.is_none())?;
    Some(UnmeasuredWait { request: row.key.clone(), wait_type: wait.native_type.clone()? })
}

#[cfg(test)]
mod tests;
