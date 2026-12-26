//! How long requests run, compared with earlier runs of the same work.
//!
//! The polls remember a request once it has run for a minute. When it's gone, the longest time that they saw is one that a
//! later run can be compared with.
use super::{
    recurring::{POLL_COVERS_MS, QUIET_MS},
    waits::{waited_ms, waits_for_lock},
};
use crate::ledger::{KNOWN_RUN_LEAST_MS, began_in};
use culprit_model::{
    ActivityKey, Counter, UtcInstant,
    i18n::{Message, MessageValue},
    ledger::UtcHour,
    message,
    workload::family::WorkExtent,
};
use culprit_protocol::{
    activity::{ActivityPoint, ActivitySession, RunKey},
    blocking::{
        LongRequest, LongRun, LongRuns, MAX_LISTED_RUNS, MAX_LONG_REQUESTS, MAX_RUN_KEYS, PollWatch, UsualRun,
        UsualRunOf,
    },
    collector_fleet::ActivityPolicy,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// One question for the ledger: how long did this work take before? The answer can depend on when a request began.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EarlierRuns {
    pub key: RunKey,
    pub began: UtcHour,
}

/// What the time of a request is compared with.
#[derive(Clone, Copy)]
pub struct RunLimits<'a> {
    pub policy: &'a ActivityPolicy,
    /// What the ledger knows of the work that [`runs_to_look_up`] named.
    known: Option<&'a BTreeMap<EarlierRuns, UsualRun>>,
}

impl<'a> RunLimits<'a> {
    pub fn with_earlier_runs(policy: &'a ActivityPolicy, known: &'a BTreeMap<EarlierRuns, UsualRun>) -> Self {
        Self { policy, known: Some(known) }
    }

    pub fn known(&self) -> Option<&'a BTreeMap<EarlierRuns, UsualRun>> {
        self.known
    }
}

/// Nothing is known of earlier runs.
impl<'a> From<&'a ActivityPolicy> for RunLimits<'a> {
    fn from(policy: &'a ActivityPolicy) -> Self {
        Self { policy, known: None }
    }
}

/// The work of which the ledger has to say how long it took before. Each request asks once for each thing that it runs,
/// until one of them is known.
pub fn runs_to_look_up<'a, S: ActivitySession + 'a, L: 'a>(
    rows: impl IntoIterator<Item = &'a ActivityPoint<S, L>>,
    before: Option<&PollWatch>,
    at: &UtcInstant,
) -> BTreeSet<EarlierRuns> {
    let known = before.map(|last| last.long.as_slice()).unwrap_or_default();
    let mut wanted = BTreeSet::new();
    for row in rows.into_iter().filter(|row| runs_for_long(row)) {
        let earlier = find(known, &row.key);
        let Some(ran) = row.elapsed_ms.filter(|_| earlier.is_none_or(|one| one.usual.is_none())) else { continue };
        let is_new = |key: &RunKey| earlier.is_none_or(|one| !one.keys.contains(key));
        let began = began_in(at, ran);
        wanted.extend(row.run_keys().into_iter().filter(is_new).map(|key| EarlierRuns { key, began }));
    }
    wanted
}

/// Every request of this poll that has run for a minute and can be recognized, the longest first. `watch` keeps as many of
/// them as it has room for. Its pauses have to be known already, because the time of a request that pauses isn't work.
///
/// An incomplete poll doesn't show that a request it didn't list has ended.
pub fn long_requests<'a, S: ActivitySession + 'a, L: 'a>(
    rows: impl IntoIterator<Item = &'a ActivityPoint<S, L>>,
    sees_every_session: bool,
    before: Option<&PollWatch>,
    limits: RunLimits<'_>,
    watch: &mut PollWatch,
) -> Vec<LongRequest> {
    let before = before.filter(|last| last.scope_id == watch.scope_id);
    let known = before.map(|last| last.long.as_slice()).unwrap_or_default();
    let since =
        |at: &UtcInstant| u64::try_from((watch.at.datetime() - at.datetime()).num_milliseconds()).unwrap_or_default();
    let gap = before.map_or(0, |last| since(&last.at).min(POLL_COVERS_MS));
    let pauses = |request: &ActivityKey| watch.pausing.iter().any(|one| one.request == *request);
    let rows: Vec<_> = rows.into_iter().filter(|row| row.key.request.is_some()).collect();
    let seen = rows.iter().filter(|row| runs_for_long(row) && !pauses(&row.key)).filter_map(|row| {
        let now = row.run_keys();
        let earlier = find(known, &row.key);
        let mut keys = earlier.map(|one| one.keys.clone()).unwrap_or_default();
        for key in &now {
            if keys.len() < MAX_RUN_KEYS && !keys.contains(key) {
                keys.push(key.clone());
            }
        }
        if keys.is_empty() {
            return None;
        }
        // The first look that finds an earlier run decides. The longest of everything that a request runs would be too long.
        let usual = earlier.and_then(|one| one.usual.clone());
        let began = began_in(&watch.at, row.elapsed_ms?);
        let earlier_runs = |key: &RunKey| limits.known?.get(&EarlierRuns { key: key.clone(), began }).cloned();
        let usual = usual.or_else(|| now.iter().find_map(earlier_runs));
        let longest = row.elapsed_ms?.max(earlier.map(|one| one.longest_ms).unwrap_or(Counter::new(0)));
        let waits = waited_ms(row).filter(|_| waits_for_lock(row)).map_or(0, Counter::get);
        // The poll before counted the wait up to then.
        let locked = earlier.map_or(waits, |one| one.locked_ms.get().saturating_add(waits.min(gap)));
        Some(LongRequest {
            request: row.key.clone(),
            keys,
            longest_ms: longest,
            locked_ms: Counter::new(locked.min(longest.get())),
            seen_at: watch.at.clone(),
            usual,
        })
    });
    let is_unlisted = |one: &&LongRequest| {
        !sees_every_session && since(&one.seen_at) < QUIET_MS && rows.iter().all(|row| row.key != one.request)
    };
    let mut long: Vec<_> = seen.chain(known.iter().filter(is_unlisted).cloned()).collect();
    long.sort_by_key(|one| Reverse(one.longest_ms));
    watch.long = long.iter().take(MAX_LONG_REQUESTS).cloned().collect();
    long
}

/// The runs that are over with the poll of `after` and that say how long their work takes. One that mostly waited for a
/// lock doesn't: it took so long because of somebody else.
pub fn ended_runs<'a>(before: Option<&'a PollWatch>, after: &'a PollWatch) -> impl Iterator<Item = &'a LongRequest> {
    let goes_on = |one: &LongRequest| {
        find(&after.long, &one.request).is_some() || after.pausing.iter().any(|other| other.request == one.request)
    };
    let was_blocked = |one: &LongRequest| one.locked_ms.get().saturating_mul(2) > one.longest_ms.get();
    let known = before.map(|last| last.long.as_slice()).unwrap_or_default();
    known.iter().filter(move |one| !goes_on(one) && !was_blocked(one))
}

/// From when on the duration of this request is worth an incident. `None` if it never is.
pub fn running_limit_ms<S, L>(row: &ActivityPoint<S, L>, policy: &ActivityPolicy, long: &[LongRequest]) -> Option<u32> {
    policy.running_limit_ms(row.is_maintenance(), known_limit_ms(&row.key, long))
}

pub fn known_limit_ms(request: &ActivityKey, long: &[LongRequest]) -> Option<u32> {
    Some(find(long, request)?.usual.as_ref()?.limit_ms)
}

/// The case with one more poll that saw these requests take too long. Without a case it's the first poll of a new one.
pub fn too_long_again<S, L>(
    case: Option<&LongRuns>,
    rows: &[&ActivityPoint<S, L>],
    long: &[LongRequest],
    watch: &PollWatch,
) -> LongRuns {
    let seen: Vec<_> = rows.iter().filter_map(|row| Some((*row, row.elapsed_ms?, find(long, &row.key)))).collect();
    let mut next = case.cloned().unwrap_or_else(|| LongRuns {
        keys: vec![],
        usual: seen.iter().find_map(|(_, _, known)| known.as_ref()?.usual.clone()),
        runs: vec![],
        left_out: 0,
        last: watch.reached,
    });
    next.last = watch.reached;
    for (row, ran, known) in seen {
        for key in known.map(|one| one.keys.as_slice()).unwrap_or_default() {
            if next.keys.len() < MAX_RUN_KEYS && !next.keys.contains(key) {
                next.keys.push(key.clone());
            }
        }
        let before = next.runs.iter().position(|run| run.request == row.key).map(|at| next.runs.remove(at));
        let longest_ms = before.map_or(ran, |run| run.longest_ms.max(ran));
        next.runs.push(LongRun { request: row.key.clone(), longest_ms, seen_at: watch.at.clone() });
    }
    let too_many = next.runs.len().saturating_sub(MAX_LISTED_RUNS);
    next.runs.drain(..too_many);
    next.left_out = next.left_out.saturating_add(u32::try_from(too_many).unwrap_or(u32::MAX));
    next
}

/// How long it ran, and what that was compared with.
pub fn how_long(case: &LongRuns) -> Vec<Message> {
    let duration = |ms: Counter| MessageValue::Duration(ms.get() as f64);
    let Some(ran) = case.runs.iter().map(|run| run.longest_ms).max().map(duration) else { return vec![] };
    let said = match &case.usual {
        None => message!("view.long_runs.no_earlier_run", ran = ran),
        Some(UsualRun { longest_ms, extent, of, .. }) => {
            let usual = duration(*longest_ms);
            match (of, extent) {
                (UsualRunOf::Work, WorkExtent::Exact) => message!("view.long_runs.compared", ran = ran, usual = usual),
                (UsualRunOf::Work, WorkExtent::AtLeast) => {
                    message!("view.long_runs.compared_at_least", ran = ran, usual = usual)
                }
                // Only the polls know such a request, so they saw a part of its time at most.
                (UsualRunOf::CallerAtThisHour, _) => {
                    message!("view.long_runs.compared_caller_hour", ran = ran, usual = usual)
                }
                (UsualRunOf::Caller, _) => message!("view.long_runs.compared_caller", ran = ran, usual = usual),
            }
        }
    };
    vec![said]
}

fn runs_for_long<S, L>(row: &ActivityPoint<S, L>) -> bool {
    row.key.request.is_some() && row.elapsed_ms.is_some_and(|ran| ran.get() >= u64::from(KNOWN_RUN_LEAST_MS))
}

fn find<'a>(long: &'a [LongRequest], request: &ActivityKey) -> Option<&'a LongRequest> {
    long.iter().find(|one| one.request == *request)
}

#[cfg(test)]
mod tests;
