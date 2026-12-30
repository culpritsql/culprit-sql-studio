//! How long requests run, compared with earlier runs of the same work.
//!
//! The polls remember a request once it has run for a minute. When it's gone, the longest time that they saw is one that a
//! later run can be compared with.
use super::{
    recurring::{POLL_COVERS_MS, QUIET_MS, came_too_late, since},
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
        LongRequest, LongRun, LongRuns, MAX_LISTED_RUNS, MAX_LONG_REQUESTS, MAX_RUN_KEYS, PollWatch, SameWait,
        UsualRun, UsualRunOf,
    },
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// One question for the ledger: how long did this work take before? The answer can depend on when a request began.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EarlierRuns {
    pub key: RunKey,
    pub began: UtcHour,
}

/// After so long without a run that takes too long, the case is over.
const NO_LONG_RUN_FOR_MS: u64 = 60 * 60 * 1_000;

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

/// Every request of this poll that has run for a minute, the longest first. `watch` keeps as many of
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
    let elapsed_since =
        |at: &UtcInstant| u64::try_from((watch.at.datetime() - at.datetime()).num_milliseconds()).unwrap_or_default();
    let gap = before.map_or(0, |last| elapsed_since(&last.at).min(POLL_COVERS_MS));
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
            always_in: wait_so_far(row, earlier),
        })
    });
    let is_unlisted = |one: &&LongRequest| {
        !sees_every_session && elapsed_since(&one.seen_at) < QUIET_MS && rows.iter().all(|row| row.key != one.request)
    };
    let mut long: Vec<_> = seen.chain(known.iter().filter(is_unlisted).cloned()).collect();
    long.sort_by_key(|one| Reverse(one.longest_ms));
    watch.long = long.iter().take(MAX_LONG_REQUESTS).cloned().collect();
    long
}

/// The one wait in which every poll found this request so far, with this one.
fn wait_so_far<S, L>(row: &ActivityPoint<S, L>, earlier: Option<&LongRequest>) -> Option<SameWait> {
    let now = row.request_wait()?.native_type.as_ref()?;
    let Some(earlier) = earlier else { return Some(SameWait { wait_type: now.clone(), polls: 1 }) };
    let before = earlier.always_in.as_ref().filter(|before| before.wait_type == *now)?;
    Some(SameWait { polls: before.polls.saturating_add(1), ..before.clone() })
}

/// So many polls found this request, and all of them in its present wait. `None` if one of them found it otherwise, or if
/// it has run for less than a minute.
pub(super) fn polls_in_one_wait(request: &ActivityKey, long: &[LongRequest]) -> Option<u32> {
    Some(find(long, request)?.always_in.as_ref()?.polls)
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

/// A case about requests that take too long, that was open before this poll.
pub struct OpenRuns<'c, Id> {
    pub id: Id,
    /// The request that it was opened with.
    pub request: &'c ActivityKey,
    pub case: Option<&'c LongRuns>,
}

/// Requests of one poll that take too long and do the same work, the longest first.
pub struct SameWork<'a, Id, Row> {
    pub continues: Option<Id>,
    pub longest: &'a Row,
    pub runs: Vec<&'a Row>,
}

/// One case for all runs of the same work, so that a job that takes too long each hour isn't a new case each time. A request
/// that nobody can recognize has a case of its own.
pub fn same_work<'a, 'c, Id: Copy, S, L>(
    rows: &[&'a ActivityPoint<S, L>],
    long: &[LongRequest],
    open: impl IntoIterator<Item = OpenRuns<'c, Id>>,
) -> Vec<SameWork<'a, Id, ActivityPoint<S, L>>> {
    struct Group<'k, 'a, Id, Row> {
        continues: Option<Id>,
        keys: BTreeSet<&'k RunKey>,
        requests: BTreeSet<&'k ActivityKey>,
        runs: Vec<&'a Row>,
    }
    let mut groups: Vec<Group<'_, 'a, Id, ActivityPoint<S, L>>> = Vec::new();
    for one in open {
        let runs = one.case.map(|case| case.runs.as_slice()).unwrap_or_default();
        groups.push(Group {
            continues: Some(one.id),
            keys: one.case.map(|case| case.keys.iter().collect()).unwrap_or_default(),
            requests: runs.iter().map(|run| &run.request).chain([one.request]).collect(),
            runs: vec![],
        });
    }
    let mut rows = rows.to_vec();
    rows.sort_by_key(|row| (Reverse(row.elapsed_ms), &row.key));
    for row in rows {
        let keys: BTreeSet<_> = find(long, &row.key).map(|one| one.keys.iter().collect()).unwrap_or_default();
        let (same, others): (Vec<_>, Vec<_>) =
            groups.into_iter().partition(|group| group.requests.contains(&row.key) || !group.keys.is_disjoint(&keys));
        // An open case comes before a new one, so it's the first of them.
        let new = Group { continues: None, keys, requests: [&row.key].into(), runs: vec![row] };
        let joined = same.into_iter().chain([new]).reduce(|mut one, other| {
            one.keys.extend(other.keys);
            one.requests.extend(other.requests);
            one.runs.extend(other.runs);
            one
        });
        groups = joined.into_iter().chain(others).collect();
        groups.sort_by_key(|group| group.continues.is_none());
    }
    let with_runs = |mut group: Group<'_, 'a, Id, ActivityPoint<S, L>>| {
        group.runs.sort_by_key(|row| (Reverse(row.elapsed_ms), &row.key));
        Some(SameWork { continues: group.continues, longest: group.runs.first().copied()?, runs: group.runs })
    };
    groups.into_iter().filter_map(with_runs).collect()
}

/// Whether the polls covered an hour since they last saw a run take too long. A case about a request that nobody can
/// recognize is over with that request.
pub fn runs_are_over(case: &LongRuns, watch: &PollWatch) -> bool {
    case.keys.is_empty() || since(&case.last, watch).covered_ms.get() >= NO_LONG_RUN_FOR_MS
}

/// Whether to ask about a run what the question about an earlier one came too late for.
pub fn asks_about_another_run(
    before: Option<&LongRuns>,
    now: &LongRuns,
    has_answer: bool,
    issue: Option<&DiagnosticAnalysisIssue>,
) -> bool {
    let is_another = before.is_some_and(|before| before.count() < now.count());
    is_another && !has_answer && came_too_late(issue) && now.count().is_power_of_two()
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
    let several = (case.count() > 1).then(|| message!("view.long_runs.several", runs = case.count()));
    [said].into_iter().chain(several).collect()
}

fn runs_for_long<S, L>(row: &ActivityPoint<S, L>) -> bool {
    row.key.request.is_some() && row.elapsed_ms.is_some_and(|ran| ran.get() >= u64::from(KNOWN_RUN_LEAST_MS))
}

fn find<'a>(long: &'a [LongRequest], request: &ActivityKey) -> Option<&'a LongRequest> {
    long.iter().find(|one| one.request == *request)
}

#[cfg(test)]
mod tests;
