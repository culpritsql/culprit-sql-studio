//! Requests whose own work says whether they go on, and not the time of their wait.
//!
//! While a client doesn't take its rows, a server can start the same wait again every few seconds. The time of that wait
//! is then the same for a client that has stopped and for one that reads slowly.
//!
//! Not every server counts what a request does while it runs, or measures its wait. Then two polls can't tell the two
//! apart either, and a wait for a client is normal for every large result. So such a request counts only if it takes too
//! long anyway. Its wait then says why.
use super::{
    lasting::TwoPolls,
    long_runs::polls_in_one_wait,
    waits::{WaitGroup, Waits},
};
use culprit_check_kit::incident_limit::{IncidentLimit, StandsStill};
use culprit_model::ActivityKey;
use culprit_protocol::{
    activity::{ActivityLock, ActivityPoint, ActivitySession},
    blocking::{LongRequest, StillRequest},
};
use std::collections::BTreeMap;

/// What a poll says of such a request.
pub(super) struct Stillness {
    /// As the next poll has to know it.
    pub request: StillRequest,
    /// Two polls that lie far enough apart saw it do nothing.
    pub is_long: bool,
}

/// Requests that already take too long and that every poll found in the same wait, each with the number of these polls.
#[derive(Clone, Debug, Default)]
pub struct AllAlong<'a>(BTreeMap<&'a ActivityKey, u32>);

impl<'a> AllAlong<'a> {
    /// `takes_too_long` is the rule for a long request.
    pub fn of<S: 'a, L: 'a>(
        rows: impl IntoIterator<Item = &'a ActivityPoint<S, L>>,
        long: &[LongRequest],
        takes_too_long: impl Fn(&ActivityPoint<S, L>) -> bool,
    ) -> Self {
        let polls = |row: &'a ActivityPoint<S, L>| Some((&row.key, polls_in_one_wait(&row.key, long)?));
        Self(rows.into_iter().filter(|row| takes_too_long(row)).filter_map(polls).collect())
    }

    /// How many polls before this one saw one of these requests wait.
    pub fn polls_before<S, L>(&self, waiting: &[&ActivityPoint<S, L>]) -> u32 {
        let polls = waiting.iter().filter_map(|row| self.0.get(&row.key)).max();
        polls.map_or(0, |polls| polls.saturating_sub(1))
    }

    pub(super) fn is_long(&self, request: &ActivityKey, limit: StandsStill) -> bool {
        self.0.get(request).is_some_and(|polls| *polls >= limit.polls_without_counters)
    }
}

/// Whether the wait of this request for its client says why it takes so long. Then its duration needs no case of its own.
/// `limit` is the one of that wait.
///
/// Where nobody can say whether it stands still, that is so from the first poll on, and only later polls show enough of it
/// for a case. If one of them finds it otherwise, its duration counts again.
pub fn client_says_why<S, L>(
    row: &ActivityPoint<S, L>,
    limit: IncidentLimit,
    polls: TwoPolls<'_>,
    long: &[LongRequest],
) -> bool {
    asks_whether_it_stands_still(limit).is_some()
        && match stillness(row, limit, polls) {
            Some(still) => still.is_long,
            None => polls_in_one_wait(&row.key, long).is_some(),
        }
}

pub(super) fn asks_whether_it_stands_still(limit: IncidentLimit) -> Option<StandsStill> {
    match limit {
        IncidentLimit::Wait(limit) => limit.stands_still,
        _ => None,
    }
}

/// `None` if its limit is about something else, or if the poll doesn't know what it has done.
pub(super) fn stillness<S, L>(
    row: &ActivityPoint<S, L>,
    limit: IncidentLimit,
    polls: TwoPolls<'_>,
) -> Option<Stillness> {
    let limit = asks_whether_it_stands_still(limit)?;
    let work = row.request_counters.clone().filter(StandsStill::can_judge)?;
    let wait_type = row.request_wait()?.native_type.clone()?;
    let now = StillRequest { request: row.key.clone(), wait_type, since: polls.at.clone(), work };
    let known = polls.before.and_then(|last| last.short.still.iter().find(|known| known.is_same_wait(&now)));
    let unchanged = known.and_then(|known| {
        let apart_ms = polls.ms_since(&known.since)?;
        limit.did_nothing(&known.work, &now.work, apart_ms).then(|| (known.clone(), limit.is_long(apart_ms)))
    });
    let (request, is_long) = unchanged.unwrap_or((now, false));
    Some(Stillness { request, is_long })
}

impl<'a, S: ActivitySession, L: ActivityLock> Waits<'a, ActivityPoint<S, L>> {
    /// Whether the chain of the case that `shown_by` shows ends with the session of `row`.
    pub fn end_with(&self, shown_by: &ActivityPoint<S, L>, row: &ActivityPoint<S, L>) -> bool {
        let of_the_case = |group: &&WaitGroup<'_, ActivityPoint<S, L>>| {
            group.shown_by().is_some_and(|shown| shown.key == shown_by.key)
                || group.edges.iter().any(|edge| edge.waiter.key == shown_by.key)
        };
        let mut heads = self.groups.iter().filter(of_the_case).flat_map(WaitGroup::heads);
        heads.any(|head| head.is_session_of(&row.key))
    }
}

#[cfg(test)]
mod tests;
