//! Whether what the polls saw of a wait is worth a case.
//!
//! One poll sees a single moment. Two things need a second poll: many sessions that wait at once, each for milliseconds,
//! and a wait whose time the server doesn't measure. Two polls that saw a wait are no proof that it went on all the time
//! between them.
use super::{
    recurring::{QUIET_MS, SharedWait},
    waits::waited_ms,
};
use culprit_check_kit::incident_limit::{IncidentLimit, WaitExtent};
use culprit_model::{ActivityKey, Counter, identity::NativeActivityIdentity};
use culprit_protocol::{
    activity::ActivityPoint,
    blocking::{PollWatch, UnmeasuredWait, WaitCrowd},
};
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// What the owner of a trouble says about it.
pub trait Trouble {
    /// From when on it opens an incident. `None` where nothing here has to decide that.
    fn incident_limit(&self) -> Option<IncidentLimit>;
    /// What this request has in common with others in the same trouble, in the words of its owner. It is only compared.
    /// `None` if it shares nothing.
    fn shared_trouble(&self) -> Option<Cow<'_, str>>;
}

/// Those who wait together, as far as a limit asks for them.
#[derive(Clone, Debug, Default)]
pub struct Waiting<'a> {
    sessions: BTreeSet<&'a NativeActivityIdentity>,
    longest: Option<Counter>,
    seen_twice: bool,
}

impl<'a> Waiting<'a> {
    /// `waited` is `None` if the server measures no time.
    pub fn one(key: &'a ActivityKey, waited: Option<Counter>) -> Self {
        Self { sessions: BTreeSet::from([&key.session]), longest: waited, seen_twice: false }
    }

    /// `before` is what the last poll left behind.
    fn all<S, L>(rows: &[&'a ActivityPoint<S, L>], before: Option<&PollWatch>) -> Self {
        let mut all = Self::default();
        for row in rows {
            let again =
                unmeasured(row).is_some_and(|wait| before.is_some_and(|last| last.short.unmeasured.contains(&wait)));
            all.join(&Self { seen_twice: again, ..Self::one(&row.key, waited_ms(row)) });
        }
        all
    }

    fn join(&mut self, others: &Self) {
        self.sessions.extend(&others.sessions);
        self.longest = self.longest.max(others.longest);
        self.seen_twice |= others.seen_twice;
    }

    fn extent(&self, crowded_before: bool) -> WaitExtent {
        WaitExtent {
            sessions: u32::try_from(self.sessions.len()).unwrap_or(u32::MAX),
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

/// The waits of one poll that have an open case or are worth one, in the same order. `watch` keeps what the next poll
/// needs to recognize the others.
///
/// An incomplete poll neither confirms that many still wait nor shows that they don't.
pub fn worth_a_case<'a, Wait: Trouble, S, L>(
    seen: Vec<SharedWait<'a, Wait, ActivityPoint<S, L>>>,
    is_open: impl Fn(&Wait) -> bool,
    sees_every_session: bool,
    before: Option<&PollWatch>,
    watch: &mut PollWatch,
) -> Vec<SharedWait<'a, Wait, ActivityPoint<S, L>>> {
    let before = before.filter(|last| last.scope_id == watch.scope_id && last.at < watch.at);
    let is_recent = |crowd: &&WaitCrowd| {
        u64::try_from((watch.at.datetime() - crowd.at.datetime()).num_milliseconds()).is_ok_and(|age| age < QUIET_MS)
    };
    let crowds = before.filter(|_| sees_every_session).map(|last| last.short.crowds.iter()).into_iter().flatten();
    let crowds = crowds.filter(is_recent).map(|crowd| crowd.trouble.as_str()).collect();
    let candidates = seen.iter().map(|one| Candidate {
        wait: &one.wait,
        waiting: Waiting::all(&one.waiting, before),
        is_open: is_open(&one.wait),
    });
    let worth = worth_opening(&candidates.collect::<Vec<_>>(), &crowds);
    if sees_every_session {
        for trouble in worth.crowds {
            watch.short.remember_crowd(WaitCrowd { trouble, at: watch.at.clone() });
        }
    }
    let (kept, others): (Vec<_>, Vec<_>) = seen.into_iter().enumerate().partition(|(at, _)| worth.cases.contains(at));
    for wait in others.iter().flat_map(|(_, one)| &one.waiting).filter_map(|row| unmeasured(row)) {
        watch.short.remember_unmeasured(wait);
    }
    kept.into_iter().map(|(_, one)| one).collect()
}

/// What the next poll needs to recognize this wait. `None` if its time was measured, because then only that counts.
fn unmeasured<S, L>(row: &ActivityPoint<S, L>) -> Option<UnmeasuredWait> {
    let wait = row.request_wait().filter(|wait| wait.elapsed_ms.is_none())?;
    Some(UnmeasuredWait { request: row.key.clone(), wait_type: wait.native_type.clone()? })
}

#[cfg(test)]
mod tests;
