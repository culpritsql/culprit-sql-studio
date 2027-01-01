//! How long a request has waited, as far as the polls can say it.
use super::{
    standing_still::{AllAlong, asks_whether_it_stands_still, stillness},
    waits::waited_ms,
};
use culprit_check_kit::incident_limit::IncidentLimit;
use culprit_model::{ActivityKey, Counter, UtcInstant};
use culprit_protocol::{
    activity::ActivityPoint,
    blocking::{PollWatch, StillRequest, UnmeasuredWait},
};
use std::cmp::Reverse;

/// One poll, and what the one before it left behind.
#[derive(Clone, Copy)]
pub struct TwoPolls<'w> {
    pub(super) before: Option<&'w PollWatch>,
    pub(super) at: &'w UtcInstant,
    all_along: Option<&'w AllAlong<'w>>,
}

/// What they say of the wait of one request.
pub(super) struct Judged {
    /// They saw the request in this wait before, and that counts, because the time of the wait isn't known or says nothing.
    pub seen_twice: bool,
    /// The time of the wait. `None` if the server doesn't measure it, or if it says nothing.
    pub waited: Option<Counter>,
    /// Only if its own work says whether it goes on: as the next poll has to know it.
    pub still: Option<StillRequest>,
}

/// See [`TwoPolls::order`].
pub(super) type Order<'r> = (Reverse<bool>, Reverse<Option<Counter>>, Reverse<Option<Counter>>, &'r ActivityKey);

impl<'w> TwoPolls<'w> {
    /// The other poll says something only if it read the same source and was earlier.
    pub fn new(before: Option<&'w PollWatch>, scope_id: &str, at: &'w UtcInstant) -> Self {
        Self { before: before.filter(|last| last.scope_id == scope_id && last.at < *at), at, all_along: None }
    }

    /// With what the polls before the last one saw, too.
    #[must_use]
    pub fn and_all_along(self, all_along: &'w AllAlong<'w>) -> Self {
        Self { all_along: Some(all_along), ..self }
    }

    pub(super) fn judge<S, L>(self, row: &ActivityPoint<S, L>, limit: IncidentLimit) -> Judged {
        if let Some(still) = stillness(row, limit, self) {
            return Judged { seen_twice: still.is_long, waited: None, still: Some(still.request) };
        }
        if let Some(limit) = asks_whether_it_stands_still(limit).filter(|_| waited_ms(row).is_none()) {
            // The server tells neither what it did nor how long it waited.
            let is_long = self.all_along.is_some_and(|all| all.is_long(&row.key, limit));
            return Judged { seen_twice: is_long, waited: None, still: None };
        }
        let known = |wait| self.before.is_some_and(|last| last.short.unmeasured.contains(&wait));
        Judged { seen_twice: unmeasured(row).is_some_and(known), waited: waited_ms(row), still: None }
    }

    /// Whoever comes first shows the case: somebody whom both polls saw, and then the one who has waited longest. Of those
    /// who have only just been seen to stand still, the oldest request is the likeliest to have stopped.
    pub(super) fn order<'r, S, L>(self, row: &'r ActivityPoint<S, L>, limit: IncidentLimit) -> Order<'r> {
        let Judged { seen_twice, waited, still } = self.judge(row, limit);
        let since = still.and_then(|still| self.ms_since(&still.since)).map(Counter::new);
        (Reverse(seen_twice), Reverse(waited.or(since)), Reverse(row.elapsed_ms), &row.key)
    }

    pub(super) fn ms_since(self, then: &UtcInstant) -> Option<u64> {
        u64::try_from((self.at.datetime() - then.datetime()).num_milliseconds()).ok()
    }
}

/// What the next poll needs to recognize this wait. `None` if its time was measured, because then only that counts.
pub(super) fn unmeasured<S, L>(row: &ActivityPoint<S, L>) -> Option<UnmeasuredWait> {
    let wait = row.request_wait().filter(|wait| wait.elapsed_ms.is_none())?;
    Some(UnmeasuredWait { request: row.key.clone(), wait_type: wait.native_type.clone()? })
}
