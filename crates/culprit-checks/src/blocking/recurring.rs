//! One case for a wait that comes and goes.
//!
//! Requests that contend for the same page, or for the memory that is left, wait milliseconds each, thousands of times an
//! hour. A poll sees one of these waits by chance, and the next one sees others or none. So one poll without it says
//! nothing, and only a quiet time ends the case.
use super::{lasting::TwoPolls, spoken_for::still_asked_for};
use culprit_check_kit::incident_limit::{IncidentLimit, Trouble};
use culprit_model::{
    ActivityKey, Counter, UtcInstant,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    SourcePartition,
    activity::{ActivityIndex, ActivityLock, ActivityPoint, ActivitySession, CountedWaiters},
    blocking::{Contended, EarlierTexts, PollWatch, REMEMBERED_HOURS, WaitRecurrence, WatchMark},
    collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity},
};
use std::time::Duration;

/// Nobody was seen to wait for so long, so the trouble is over.
pub(super) const QUIET_MS: u64 = 15 * 60 * 1_000;
/// A poll says this much at most about the time before it. The time between two polls that lie further apart, because
/// others failed, isn't quiet.
pub(super) const POLL_COVERS_MS: u64 = 2 * 60 * 1_000;

/// Everybody whom one poll saw wait for the same thing.
pub struct SharedWait<'a, Wait, Row> {
    /// Of the request that shows it.
    pub wait: Wait,
    /// The one that opened the case as long as it waits, and else the first of `waiting`.
    pub shown_by: &'a Row,
    /// Those who show it best come first.
    pub waiting: Vec<&'a Row>,
    /// How many wait, if the server counted them. They can be more than the poll saw.
    pub counted: Option<CountedWaiters>,
}

impl<'a, Wait, Row> SharedWait<'a, Wait, Row> {
    pub fn of_one(wait: Wait, row: &'a Row) -> Self {
        Self { wait, shown_by: row, waiting: vec![row], counted: None }
    }
}

impl<'a, Wait, S, L> SharedWait<'a, Wait, ActivityPoint<S, L>> {
    /// The wait of a case that `opened` began with `wait`. As long as that request waits, it goes on showing the case,
    /// because a second look at the same request says more than one at another.
    pub fn of_case(self, wait: Wait, opened: Option<&ActivityKey>) -> Self {
        let opener = self.waiting.iter().find(|row| Some(&row.key) == opened);
        Self { wait, shown_by: opener.copied().unwrap_or(self.shown_by), ..self }
    }

    /// Whether its case, if it has one, goes on although these may be below the limit. `last_shown_by` is the request that
    /// showed the case last.
    pub fn goes_on_below_the_limit(&self, last_shown_by: Option<&ActivityKey>) -> bool
    where
        Wait: Trouble,
    {
        let contended = self.wait.contended();
        contended.is_none_or(|contended| self.waiting.iter().any(|row| carries_on(&contended, &row.key, last_shown_by)))
    }
}

/// Every application lets the server wait for a moment now and then. That opens no case, and it keeps none open either.
pub(super) fn is_normal_for_a_moment(contended: &Contended) -> bool {
    match contended {
        Contended::Client(_) => true,
        Contended::Resource(_) | Contended::Shortage(_) | Contended::Unnamed(_) => false,
    }
}

/// Whether the wait of this request alone shows that a case goes on. Somebody else has to reach the limit where a short
/// wait is normal.
fn carries_on(contended: &Contended, request: &ActivityKey, last_shown_by: Option<&ActivityKey>) -> bool {
    !is_normal_for_a_moment(contended) || last_shown_by == Some(request)
}

/// What the polls of this server have covered with this one, which is at `at`.
pub fn watched(
    previous: Option<&PollWatch>,
    (server, scope_id): (&SourcePartition, &str),
    at: &UtcInstant,
    sees_every_waiter: bool,
) -> PollWatch {
    let previous = previous.filter(|watch| watch.scope_id == scope_id);
    let before = previous.map_or(NOTHING, |watch| watch.reached);
    let gap = previous.filter(|_| sees_every_waiter).map(|watch| at.datetime() - watch.at.datetime());
    let covered = gap.and_then(|gap| u64::try_from(gap.num_milliseconds()).ok()).unwrap_or_default();
    PollWatch {
        scope_id: scope_id.into(),
        partition: server.clone(),
        hides_its_start: false,
        at: at.clone(),
        reached: WatchMark {
            polls: before.polls.saturating_add(1),
            covered_ms: Counter::new(before.covered_ms.get().saturating_add(covered.min(POLL_COVERS_MS))),
        },
        ended: previous.map(|watch| watch.ended.clone()).unwrap_or_default(),
        // An incomplete poll doesn't show that a wait is gone.
        short: previous.filter(|_| !sees_every_waiter).map(|watch| watch.short.clone()).unwrap_or_default(),
        pausing: vec![],
        long: vec![],
        texts: previous.map(|watch| still_useful(&watch.texts, at)).unwrap_or_default(),
        spoken_for: previous.map(|watch| still_asked_for(&watch.spoken_for, at)).unwrap_or_default(),
    }
}

fn still_useful(texts: &[EarlierTexts], at: &UtcInstant) -> Vec<EarlierTexts> {
    let is_recent = |read: &&EarlierTexts| (at.datetime() - read.read_at.datetime()).num_hours() < REMEMBERED_HOURS;
    texts.iter().filter(is_recent).cloned().collect()
}

/// Joins the requests that wait for the same thing.
pub fn shared_waits<'a, Wait: Trouble, S, L>(
    waits: impl IntoIterator<Item = (Wait, &'a ActivityPoint<S, L>)>,
    polls: TwoPolls<'_>,
) -> Vec<SharedWait<'a, Wait, ActivityPoint<S, L>>> {
    let order = |(wait, row): (Wait, &'a ActivityPoint<S, L>)| (polls.order(row, wait.declared().limit), wait, row);
    let mut waits: Vec<_> = waits.into_iter().map(order).collect();
    waits.sort_by_key(|(order, ..)| *order);
    let mut shared: Vec<(Option<Contended>, SharedWait<'a, Wait, _>)> = Vec::new();
    for (_, wait, row) in waits {
        let same = wait.contended();
        match shared.iter_mut().find(|(contended, _)| *contended == same) {
            Some((_, one)) => one.waiting.push(row),
            None => shared.push((same, SharedWait::of_one(wait, row))),
        }
    }
    shared.into_iter().map(|(_, one)| one).collect()
}

/// Whether a read shows that nobody waits for it at that moment. `last_shown_by` is the request that showed the case last.
/// Of a client, others can wait for a moment without saying anything about the case.
pub fn nobody_waits_for<S: ActivitySession, L: ActivityLock>(
    index: &ActivityIndex<'_, ActivityPoint<S, L>>,
    sees_every_waiter: bool,
    contended: &Contended,
    last_shown_by: Option<&ActivityKey>,
) -> bool {
    let mut telling = index.by_key().values().filter(|row| carries_on(contended, &row.key, last_shown_by));
    sees_every_waiter && !telling.any(|row| row.waits_for(contended))
}

/// Whether a wait for this belongs to the case.
pub fn is_same_trouble(case: &WaitRecurrence, contended: &Contended) -> bool {
    case.waited_for == *contended
}

/// The case with one more poll that saw the wait. Without a case it is the first poll of a new one, after `already` others
/// in a row that saw the wait and weren't enough for a case.
pub fn seen_again(
    case: Option<&WaitRecurrence>,
    contended: Contended,
    waiters: u32,
    already: u32,
    watch: &PollWatch,
) -> WaitRecurrence {
    match case {
        Some(case) => WaitRecurrence {
            samples: case.samples.saturating_add(1),
            polls: case.polls.saturating_add(since(&case.last, watch).polls),
            most_waiting: case.most_waiting.max(waiters),
            waiting: case.waiting.saturating_add(waiters),
            last: watch.reached,
            ..case.clone()
        },
        None => WaitRecurrence {
            earlier: watch.ended.iter().rev().find(|ended| ended.waited_for == contended).cloned(),
            waited_for: contended,
            samples: already.saturating_add(1),
            polls: already.saturating_add(1),
            most_waiting: waiters,
            waiting: waiters.saturating_add(already),
            last: watch.reached,
        },
    }
}

/// Whether the polls covered a quiet time since they last saw the wait.
pub fn is_over(case: &WaitRecurrence, watch: &PollWatch) -> bool {
    since(&case.last, watch).covered_ms.get() >= QUIET_MS
}

/// How long nothing may be seen of an incident with this limit until a recorded read without it ends it. A wait comes and
/// goes, whoever sees it, so it needs the same quiet time as in the polls. A read that failed in between doesn't matter,
/// because the next complete one speaks for the time since the last one.
pub fn quiet_before_the_end(limit: IncidentLimit) -> Duration {
    if matches!(limit, IncidentLimit::Wait(_)) { Duration::from_millis(QUIET_MS) } else { Duration::ZERO }
}

/// Whether to ask once more what an earlier question came too late for, when this poll saw the wait again.
pub fn asks_again(case: &WaitRecurrence, has_answer: bool, issue: Option<&DiagnosticAnalysisIssue>) -> bool {
    !has_answer && came_too_late(issue) && is_time_to_ask_again(case)
}

/// What many wait for during hours gets only a few more questions.
pub fn is_time_to_ask_again(case: &WaitRecurrence) -> bool {
    case.samples.is_power_of_two()
}

/// Whether this poll names somebody who waits after the server had only counted them. Nobody was asked before, so the
/// question is still new.
pub fn names_the_first<S, L>(waiting: &[&ActivityPoint<S, L>], issue: Option<&DiagnosticAnalysisIssue>) -> bool {
    issue == Some(&DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Wait })
        && waiting.iter().any(|row| row.request_wait().is_some())
}

/// Whether the question stays open for such a poll after a read that brought no answer. `is_open` if a poll has asked again
/// already.
pub fn may_ask_again(has_answer: bool, is_open: bool, issue: Option<&DiagnosticAnalysisIssue>) -> bool {
    !has_answer && (is_open || came_too_late(issue))
}

/// Whether the question about it came when what it asks about was over.
pub fn came_too_late(issue: Option<&DiagnosticAnalysisIssue>) -> bool {
    matches!(issue, Some(DiagnosticAnalysisIssue::NativeContextGone))
}

/// How often the polls saw it. They don't see what happens between them.
pub fn how_often(case: &WaitRecurrence) -> Vec<Message> {
    let mut said = vec![message!(
        "view.recurring.samples",
        samples = case.samples,
        polls = case.polls,
        waiting = case.most_waiting
    )];
    if case.samples > 1 {
        said.push(message!("view.recurring.waits", waits = case.waiting));
    }
    if let Some(earlier) = &case.earlier {
        let time = MessageValue::Timestamp(earlier.last_seen_at.as_str().into());
        said.push(message!("view.recurring.earlier", time = time));
    }
    said
}

const NOTHING: WatchMark = WatchMark { polls: 0, covered_ms: Counter::new(0) };

/// What the polls covered since the last one that saw the trouble. They count anew when another server took over between
/// them, and then all of it came later.
pub(super) fn since(last: &WatchMark, watch: &PollWatch) -> WatchMark {
    let now = &watch.reached;
    let last = if last.polls < now.polls && last.covered_ms <= now.covered_ms { last } else { &NOTHING };
    WatchMark { polls: now.polls - last.polls, covered_ms: Counter::new(now.covered_ms.get() - last.covered_ms.get()) }
}

#[cfg(test)]
mod tests;
