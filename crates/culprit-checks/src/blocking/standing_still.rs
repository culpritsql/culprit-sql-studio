//! Requests whose own work says whether they go on, and not the time of their wait.
//!
//! While a client doesn't take its rows, a server can start the same wait again every few seconds. The time of that wait
//! is then the same for a client that has stopped and for one that reads slowly.
use super::waits::{WaitGroup, Waits};
use culprit_check_kit::incident_limit::{IncidentLimit, StandsStill, WaitLimit};
use culprit_model::UtcInstant;
use culprit_protocol::{
    activity::{ActivityLock, ActivityPoint, ActivitySession},
    blocking::{PollWatch, StillRequest},
};

/// What a poll says of such a request.
pub(super) struct Stillness {
    /// As the next poll has to know it.
    pub request: StillRequest,
    /// Two polls that lie far enough apart saw it do nothing.
    pub is_long: bool,
}

/// `None` if the time of its wait decides: because its limit says so, or because the poll doesn't know what it has done.
pub(super) fn stillness<S, L>(
    row: &ActivityPoint<S, L>,
    limit: Option<IncidentLimit>,
    before: Option<&PollWatch>,
    at: &UtcInstant,
) -> Option<Stillness> {
    let Some(IncidentLimit::Wait(WaitLimit { stands_still: Some(limit), .. })) = limit else { return None };
    let work = row.request_counters.clone().filter(StandsStill::can_judge)?;
    let wait_type = row.request_wait()?.native_type.clone()?;
    let now = StillRequest { request: row.key.clone(), wait_type, since: at.clone(), work };
    let known = before.and_then(|last| last.short.still.iter().find(|known| known.is_same_wait(&now)));
    let unchanged = known.and_then(|known| {
        let apart_ms = u64::try_from((at.datetime() - known.since.datetime()).num_milliseconds()).ok()?;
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
