//! An idle workspace may still lack room for a whole step. Check both the serial
//! source deadline and the rest required before the next read on the same resource.
use super::{
    BTreeMap, Duration, FocusedJob, NextBatch, RESOURCE_GAP, ScheduleClass, ScheduledCollection, ScheduledJob,
    Scheduler, native_reservation,
};
use std::cmp::Ordering;

/// Cap a healthy timer's adjustment at one tenth of the minimum poll interval.
const MAX_POLL_ALIGNMENT: Duration = Duration::from_secs(6);
// Age even six-hour catalogs every ten minutes. Shorter operational periods retain their own cadence.
const MAX_BATCH_AGING_SECONDS: u64 = 600;
// Discovery and capture each need a turn before the first counters are visible.
const HISTORY_HEAD_START: u128 = 2;

/// Which of the reads that could start now goes first. Nothing else decides between them.
///
/// A follow-up looks at a wait that may be over in two seconds, so it is lost if it waits itself. Two of them on one
/// pool are a minute apart, which leaves time for the others. The SQL and plans of the costliest queries can wait
/// that minute. They go before the rest because the counters name queries that nobody can read without them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Rank {
    Rest,
    TopQueries,
    FollowUp,
    Poll,
}

#[derive(Default)]
struct Deadlines {
    workspace: Option<Duration>,
    resources: BTreeMap<String, Duration>,
}

impl Deadlines {
    fn protect(&mut self, resource: &str, due: Duration, rest: Duration) {
        self.workspace = Some(self.workspace.map_or(due, |previous| previous.min(due)));
        let finish_by = due.saturating_sub(rest);
        if let Some(previous) = self.resources.get_mut(resource) {
            *previous = (*previous).min(finish_by);
        } else {
            self.resources.insert(resource.to_owned(), finish_by);
        }
    }

    fn permits(&self, resource: &str, start: Duration, reservation: Duration) -> bool {
        let Some(end) = start.checked_add(reservation) else {
            return false;
        };
        self.workspace.is_none_or(|due| end <= due)
            && self.resources.get(resource).is_none_or(|finish_by| end <= *finish_by)
    }
}

#[derive(Default)]
pub(super) struct PeriodicDeadlines<'a> {
    periodic: Deadlines,
    incidents: Deadlines,
    heavy: Deadlines,
    last_turn: BTreeMap<&'a str, u64>,
}

impl PeriodicDeadlines<'_> {
    pub(super) fn permits(&self, job: &FocusedJob, start: Duration) -> bool {
        let fits = |limits: &Deadlines| limits.permits(&job.resource, start, native_reservation(&job.budget));
        if ScheduleClass::bounded(&job.budget) {
            // Short investigations and short background batches take turns in the
            // same opening. Neither can preempt a poll or displace a long read.
            fits(&self.incidents) && fits(&self.heavy)
        } else {
            fits(&self.periodic)
        }
    }

    /// Poll deadlines have already been protected at admission. Within a rank, age the work
    /// that fits until even a cold catalog outranks a newly due history step.
    /// Within the same priority, give the next database a turn before repeating a busy one.
    pub(super) fn urgency<N>(&self, left: &ScheduledJob<N>, right: &ScheduledJob<N>, now: Duration) -> Ordering {
        let last = |pending: &ScheduledJob<N>| self.last_turn.get(pending.job.target.as_str());
        left.rank()
            .cmp(&right.rank())
            .then_with(|| left.priority(now).cmp(&right.priority(now)))
            .then_with(|| last(right).cmp(&last(left)))
            .then_with(|| right.due.cmp(&left.due))
            .then_with(|| right.turn.cmp(&left.turn))
    }
}

impl<N> ScheduledJob<N> {
    pub(super) fn rank(&self) -> Rank {
        if ScheduleClass::for_schedule(&self.job.schedule) == ScheduleClass::Incident {
            Rank::Poll
        } else if self.continuation == Some(NextBatch::TopQueries) {
            Rank::TopQueries
        } else {
            Rank::Rest
        }
    }

    /// Reserve a turn for each source at startup and for the counters that precede plan batches.
    /// Begin prioritizing these at half a period overdue, leaving room for other databases in the pool.
    fn priority(&self, now: Duration) -> (Duration, u128) {
        let schedule = &self.job.schedule;
        let regular = u64::from(schedule.every_seconds);
        let overdue = now.saturating_sub(self.due);
        let history = matches!(schedule.collection, ScheduledCollection::QueryHistory { .. });
        let short = ScheduleClass::short_batch(schedule);
        let waiting = if short && (self.awaiting_first_attempt || (history && !self.is_continuing())) {
            overdue.saturating_sub(Duration::from_secs(regular) / 2)
        } else {
            Duration::ZERO
        };
        let interval = if short { regular.min(MAX_BATCH_AGING_SECONDS) } else { regular };
        // A retry has already served its full backoff before it can compete here.
        // Give it the same turn as a continuing batch so queued plans cannot starve counters.
        let resuming = self.is_continuing() || (self.failures > 0 && self.supports_continuation());
        let cadence = if resuming { super::cadence::CONTINUATION_DELAY.as_secs() } else { interval };
        let credit = Duration::from_secs(interval.saturating_sub(cadence));
        let age = overdue.saturating_add(credit).as_nanos() / u128::from(cadence);
        let head_start = if history { HISTORY_HEAD_START * Duration::from_secs(1).as_nanos() } else { 0 };
        (waiting, age + head_start)
    }
}

impl<N: Clone + Eq> Scheduler<N> {
    /// Independent poll clocks can drift until no gap anywhere fits even a short read.
    /// Open a gap after the first poll in inventory order. Move only the timer being
    /// renewed, never a promised deadline or the hard admission check below.
    pub(super) fn renewed_deadline(&self, pending: &ScheduledJob<N>, now: Duration) -> Duration {
        let next = pending.due;
        let schedule = &pending.job.schedule;
        let peer = |job: &ScheduledJob<N>| {
            let other = &job.job.schedule;
            other.every_seconds == schedule.every_seconds
                && other.jitter_seconds == 0
                && ScheduleClass::for_schedule(other) == ScheduleClass::Incident
        };
        if !peer(pending) {
            return next;
        }
        let mut polls = self.jobs.iter().filter(|job| peer(job)).map(|job| self.periodic_ready_at(job));
        let Some(anchor) = polls.next().filter(|due| now < *due && *due < next) else {
            return next;
        };
        let Some(reservation) = self.waiting_batch_reservation(now) else {
            return next;
        };
        // A shared-pool opening includes the poll itself, plus rest on either side of the batch.
        let opening = ScheduleClass::healthy_step(schedule) + ScheduleClass::poll_gap() * 2 + reservation;
        let align_to = anchor.saturating_add(opening);
        if next >= align_to {
            return next;
        }
        let mut cycle = vec![now, anchor, next];
        cycle.extend(polls.filter(|due| now < *due && *due < next));
        cycle.sort_unstable();
        if cycle.windows(2).any(|pair| pair[1] - pair[0] >= opening) {
            return next;
        }
        align_to.min(next.saturating_add(MAX_POLL_ALIGNMENT))
    }

    fn waiting_batch_reservation(&self, now: Duration) -> Option<Duration> {
        let focus = self.active.as_ref().and_then(|admitted| admitted.waiting_focus);
        self.jobs
            .iter()
            .filter(|job| {
                let schedule = &job.job.schedule;
                ScheduleClass::short_batch(schedule)
                    && ScheduleClass::for_schedule(schedule) == ScheduleClass::Background
                    && self.periodic_ready_at(job) <= now
            })
            .map(|job| native_reservation(&job.job.schedule.budget))
            .chain(focus)
            .max()
    }

    pub(super) fn periodic_deadlines(&self) -> PeriodicDeadlines<'_> {
        let mut deadlines = PeriodicDeadlines::default();
        for pending in self.jobs.iter().filter(|pending| !self.held.contains(&pending.job.resource)) {
            let due = self.periodic_ready_at(pending).max(pending.protected_deadline);
            let class = ScheduleClass::for_schedule(&pending.job.schedule);
            if pending.attempts > 0 {
                let last = deadlines.last_turn.entry(pending.job.target.as_str()).or_default();
                *last = (*last).max(pending.turn);
            }
            deadlines.periodic.protect(&pending.job.resource, due, class.after_focus());
            if class == ScheduleClass::Incident {
                deadlines.incidents.protect(&pending.job.resource, due, ScheduleClass::poll_gap());
            } else if !ScheduleClass::short_batch(&pending.job.schedule) {
                deadlines.heavy.protect(&pending.job.resource, due, RESOURCE_GAP);
            }
        }
        deadlines
    }

    /// Once the first possible start misses a poll, a later start cannot fit either.
    /// Both waiting and taking must yield to that poll instead of spinning on overdue work.
    pub(super) fn periodic_admission_at(
        &self,
        pending: &ScheduledJob<N>,
        now: Duration,
        deadlines: &PeriodicDeadlines,
    ) -> Option<Duration> {
        let job = &pending.job;
        if self.held.contains(&job.resource) {
            return None;
        }
        let at = self.periodic_ready_at(pending).max(now);
        if ScheduleClass::for_schedule(&job.schedule) == ScheduleClass::Incident
            || deadlines.incidents.permits(&job.resource, at, native_reservation(&job.schedule.budget))
        {
            Some(at)
        } else {
            None
        }
    }
}
