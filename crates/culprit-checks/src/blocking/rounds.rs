//! A request that works in rounds, such as the job of change data capture: it reads the log, pauses and reads again.
//!
//! The server measures it from its start, so it seems to have been running for days. Nobody waits for that. What counts
//! is how long it has been at work since its last pause, and only the polls can tell.
use super::recurring::{POLL_COVERS_MS, QUIET_MS};
use culprit_model::Counter;
use culprit_protocol::{
    activity::ActivityPoint,
    blocking::{MAX_PAUSING_REQUESTS, PausingRequest, PollWatch},
};
use std::cmp::Reverse;

/// Keeps in `watch` which requests of this poll a poll has ever seen in a pause of their own.
///
/// A poll that doesn't have every request doesn't show that one it didn't list has ended.
pub fn watch_pauses<'a, S: 'a, L: 'a>(
    rows: impl IntoIterator<Item = &'a ActivityPoint<S, L>>,
    sees_every_request: bool,
    before: Option<&PollWatch>,
    watch: &mut PollWatch,
) {
    let before = before.filter(|last| last.scope_id == watch.scope_id);
    let known = before.map(|last| last.pausing.as_slice()).unwrap_or_default();
    let gap = before.and_then(|last| u64::try_from((watch.at.datetime() - last.at.datetime()).num_milliseconds()).ok());
    let gap = gap.unwrap_or_default().min(POLL_COVERS_MS);
    let mut rows: Vec<_> = rows.into_iter().filter(|row| row.key.request.is_some()).collect();
    rows.sort_by_key(|row| Reverse(row.elapsed_ms));
    let seen = rows.iter().filter_map(|row| {
        let earlier = known.iter().find(|one| one.request == row.key);
        let at_work_ms = match earlier.map(|one| one.at_work_ms) {
            _ if row.is_pausing() => None,
            Some(None) => Some(0),
            Some(Some(before)) => Some(before.get().saturating_add(gap)),
            None => return None,
        };
        Some(PausingRequest { request: row.key.clone(), at_work_ms: at_work_ms.map(Counter::new) })
    });
    let unlisted = known.iter().filter(|one| !sees_every_request && rows.iter().all(|row| row.key != one.request));
    watch.pausing = seen.chain(unlisted.cloned()).take(MAX_PAUSING_REQUESTS).collect();
}

/// Whether a request that has run for longer than `running_after_ms` was at work for all that time, as far as the polls
/// can tell. `before` is what the last poll left, and `watch` belongs to this one.
///
/// Whoever sees a request for the first time can't know that it works in rounds. So it takes a second poll, which then
/// takes the time from the server.
pub fn is_long_at_work<S, L>(
    row: &ActivityPoint<S, L>,
    before: Option<&PollWatch>,
    watch: &PollWatch,
    running_after_ms: u32,
) -> bool {
    if row.is_pausing() {
        return false;
    }
    match watch.pausing.iter().find(|one| one.request == row.key) {
        Some(known) => known.at_work_ms.is_some_and(|ms| ms.get() >= u64::from(running_after_ms)),
        None => was_running_at_the_last_poll(row, before, watch),
    }
}

/// An incomplete poll may not have listed the request. It counts all the same, because a server can have so many
/// sessions that no poll is ever complete.
fn was_running_at_the_last_poll<S, L>(
    row: &ActivityPoint<S, L>,
    before: Option<&PollWatch>,
    watch: &PollWatch,
) -> bool {
    let Some(last) = before.filter(|last| last.scope_id == watch.scope_id) else { return false };
    let since = u64::try_from((watch.at.datetime() - last.at.datetime()).num_milliseconds());
    since.is_ok_and(|since| since < QUIET_MS && row.elapsed_ms.is_some_and(|elapsed| elapsed.get() >= since))
}

#[cfg(test)]
mod tests;
