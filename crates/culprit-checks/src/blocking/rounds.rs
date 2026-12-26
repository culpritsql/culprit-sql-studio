//! A request that works in rounds, such as the job of change data capture: it reads the log, pauses and reads again.
//!
//! The server measures it from its start, so it seems to have been running for days. Nobody waits for that. What counts
//! is how long it has been at work since its last pause, and only the polls can tell.
use super::recurring::POLL_COVERS_MS;
use culprit_model::Counter;
use culprit_protocol::{
    activity::ActivityPoint,
    blocking::{MAX_PAUSING_REQUESTS, PausingRequest, PollWatch},
};
use std::cmp::Reverse;

/// Keeps in `watch` which requests of this poll a poll has ever seen in a pause of their own.
///
/// An incomplete poll doesn't show that a request it didn't list has ended.
pub fn watch_pauses<'a, S: 'a, L: 'a>(
    rows: impl IntoIterator<Item = &'a ActivityPoint<S, L>>,
    sees_every_session: bool,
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
    let unlisted = known.iter().filter(|one| !sees_every_session && rows.iter().all(|row| row.key != one.request));
    watch.pausing = seen.chain(unlisted.cloned()).take(MAX_PAUSING_REQUESTS).collect();
}

/// Whether the request only runs for so long because it works in rounds: it pauses now, or its last pause is less than
/// `running_after_ms` ago. `watch` is the one of this poll.
pub fn works_in_rounds<S, L>(row: &ActivityPoint<S, L>, watch: &PollWatch, running_after_ms: u32) -> bool {
    let known = watch.pausing.iter().find(|one| one.request == row.key);
    row.is_pausing() || known.is_some_and(|one| one.at_work_ms.is_none_or(|ms| ms.get() < u64::from(running_after_ms)))
}

#[cfg(test)]
mod tests;
