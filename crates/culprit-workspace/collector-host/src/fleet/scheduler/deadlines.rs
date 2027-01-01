//! An idle workspace may still lack room for a whole step. Check both the serial
//! source deadline and the rest required before the next read on the same resource.
use super::{
    BTreeMap, CollectionBudget, Duration, FleetSchedule, FocusStatus, FocusedAdmission, FocusedJob, Moment, NextBatch,
    RESOURCE_GAP, ScheduleClass, ScheduledCollection, ScheduledJob, Scheduler, native_reservation, poll_gaps,
    pressure::TurnsPastLoad,
};
use std::cmp::Ordering;

/// Cap a healthy timer's adjustment at one tenth of the minimum poll interval.
const MAX_POLL_ALIGNMENT: Duration = Duration::from_secs(6);
// Age even six-hour catalogs every ten minutes. Shorter operational periods retain their own cadence.
const MAX_BATCH_AGING_SECONDS: u64 = 600;
// Discovery and capture each need a turn before the first counters are visible.
const HISTORY_HEAD_START: u128 = 2;
/// A pool that has read no query history for so long owes it a turn, and so it does to everything else but the polls.
/// Of those reads, the one that has waited longest gets the next opening between the polls.
pub(super) const OWED_AFTER: Duration = Duration::from_secs(480);
/// Without an opening until then, it starts as soon as every poll behind it would still be in time.
const TAKEN_AFTER: Duration = Duration::from_secs(600);
/// How long a read waits for an opening after it was due. Then it is late and starts as soon as no poll is due and every
/// poll behind it would still be in time, so a poll waits for one late read at most. Each read has this for itself: a
/// read with a shorter limit finds an opening more often, and what it reads is no replacement.
fn longest_wait(every_seconds: u32) -> Duration {
    (Duration::from_secs(u64::from(every_seconds)) / 2).min(TAKEN_AFTER)
}

/// Which of the reads that could start now goes first. Nothing else decides between them.
///
/// A follow-up looks at a wait that may be over in two seconds, so it is lost if it waits itself. Only a due poll goes
/// before one that can start, so it has no rank here. The first question about a new wait needs only the usual rest of
/// its pool. Any other one comes a minute after the last, which leaves time for the others. The SQL and plans of the
/// costliest queries can wait that long. They go before the rest because the counters name queries that nobody can read
/// without them. After waiting its full allowance for an opening, query history competes with the top queries.
/// Otherwise a busy sibling can keep using the pool's turn without giving that read a chance.
///
/// Query history alone can use every opening between the polls of a pool. So a pool owes a turn to query history and one
/// to the other reads from time to time. Costly polls leave no place at all, so what has looked for one long enough goes
/// before them.
///
/// What a server is about to drop is lost if nobody reads it in time. A read of that goes before everything but the polls
/// and one first question, and the one that loses data first before the others.
///
/// Any other read is late after a while, and a restart keeps that. So nearly all of them can be late after one, and they
/// stay behind the costliest queries. The one that is late by the most of its own periods is the first, so that none
/// waits for ever.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Rank {
    Rest,
    Late,
    TopQueries,
    Owed,
    Expiring,
    Poll,
    Overdue,
}

/// When a pool last read query history, and when anything else but a poll. Before the first one, when the first run
/// began. Also when it was last asked about an incident in this run, and when any of these reads had its last turn. A
/// refused one had its turn too.
#[derive(Clone, Copy, Default)]
pub(super) struct LastReads {
    pub(super) query_history: Moment,
    pub(super) others: Moment,
    pub(super) question: Option<Duration>,
    pub(super) read: Option<Duration>,
}

impl LastReads {
    fn slot<N>(&mut self, schedule: &FleetSchedule<N>) -> Option<&mut Moment> {
        if ScheduleClass::for_schedule(schedule) == ScheduleClass::Incident {
            return None;
        }
        Some(match schedule.collection {
            ScheduledCollection::QueryHistory { .. } => &mut self.query_history,
            _ => &mut self.others,
        })
    }

    pub(super) fn record<N>(&mut self, schedule: &FleetSchedule<N>, at: Duration) {
        if let Some(last) = self.slot(schedule) {
            *last = at.into();
            self.read = Some(at);
        }
    }

    pub(super) fn asked(&mut self, at: Duration) {
        self.question = Some(at);
    }

    /// From when on a question goes before the polls that are due. The rest that the pool needs between two questions
    /// is no time in which it looked for an opening.
    fn question_goes_first_at(&self, question: &FocusedAdmission) -> Option<Duration> {
        let rested = self.question.map_or(Duration::ZERO, |last| last.saturating_add(RESOURCE_GAP));
        let looks = ScheduleClass::bounded(&question.job.budget);
        looks.then(|| question.due.max(rested).saturating_add(poll_gaps::QUESTION_LOOKS_FOR))
    }

    fn owes_turn_at<N>(mut self, schedule: &FleetSchedule<N>) -> Option<Duration> {
        self.slot(schedule).map(|last| last.plus(OWED_AFTER))
    }

    /// From when on a read doesn't wait for an opening. A longer read could cost each poll more than one turn, so it
    /// always waits for one.
    fn goes_before_polls_at<N>(mut self, schedule: &FleetSchedule<N>) -> Option<Duration> {
        let last = self.slot(schedule).filter(|_| ScheduleClass::short_batch(schedule))?;
        Some(last.plus(TAKEN_AFTER))
    }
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
    /// When the first question about a live request may start.
    followup: Option<Duration>,
    /// When a poll is due and when it may start, if its pool has to rest in between.
    resting_polls: Vec<[Duration; 2]>,
    last_turn: BTreeMap<&'a str, u64>,
    last_reads: BTreeMap<&'a str, LastReads>,
    /// When the slot has to be free again, so that no poll starts too late.
    free_by: Option<Duration>,
    /// Whether a poll that is due hasn't had a turn since the last other read. Two of those would make one long gap.
    a_poll_is_waiting: bool,
    /// When the first poll is due that has had no turn since then.
    next_without_turn: Option<Duration>,
    /// Whether the last work besides polls was a question.
    a_question_was_last: bool,
    /// Whether a question about a live request could start if the polls left it a place, and a read had the last turn.
    a_question_is_waiting: bool,
    pub(super) past_load: TurnsPastLoad<'a>,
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

    /// All reads share one slot, so a background read that starts just before a follow-up may start would take it.
    fn leaves_followup(&self, start: Duration, takes: Duration, holds_up: Duration) -> bool {
        self.followup.is_none_or(|followup| {
            followup <= start || start.saturating_add(takes) <= followup.saturating_add(holds_up)
        })
    }

    pub(super) fn leaves_polls(&self, start: Duration, takes: Duration) -> bool {
        self.free_by.is_none_or(|by| start.saturating_add(takes) <= by)
    }

    /// From when on the pool of a read has waited too long for a turn that it owes. Then the read goes before a due poll,
    /// or it never would beside costly ones.
    fn pools_turn_is_over_at<N>(&self, pending: &ScheduledJob<N>) -> Option<Duration> {
        if self.a_poll_is_waiting || self.a_question_is_waiting {
            return None;
        }
        let last = self.last_reads.get(pending.job.resource.as_str())?;
        let looked = pending.due.saturating_add(poll_gaps::POOL_LOOKS_FOR);
        last.goes_before_polls_at(&pending.job.schedule).map(|turn| turn.max(looked))
    }

    /// The same beside a row of questions. The rest after each of them can leave no time for a longer read, so without this
    /// their pool would never read its query history. The read and the questions take turns.
    pub(super) fn goes_before_question_at<N>(&self, pending: &ScheduledJob<N>) -> Option<Duration> {
        self.pools_turn_is_over_at(pending).filter(|_| self.a_question_was_last)
    }

    /// From when on a read starts although a poll behind it could be too late.
    pub(super) fn starts_anyway_at<N>(&self, pending: &ScheduledJob<N>) -> Option<Duration> {
        if self.a_poll_is_waiting || self.a_question_is_waiting {
            return None;
        }
        let own_turn = pending.opening_deadline();
        self.pools_turn_is_over_at(pending).into_iter().chain(own_turn).min()
    }

    /// Whether a read of this length would make a poll late that has already waited for the last question. Without
    /// questions, `a_poll_is_waiting` is enough.
    fn holds_up_twice(&self, start: Duration, takes: Duration) -> bool {
        self.a_question_was_last && self.next_without_turn.is_some_and(|due| due < start.saturating_add(takes))
    }

    /// The same for a question. Polls on a slow disk can take all the time that there is.
    pub(super) fn question_goes_first_at(&self, question: &FocusedAdmission) -> Option<Duration> {
        let last = self.last_reads.get(question.job.resource.as_str()).filter(|_| !self.a_poll_is_waiting)?;
        last.question_goes_first_at(question)
    }

    /// A poll whose pool still rests has already waited for a read, so a late one of another pool may not run into it.
    fn leaves_resting_polls(&self, start: Duration, reservation: Duration) -> bool {
        let end = start.saturating_add(reservation);
        self.resting_polls.iter().all(|[due, ready]| start < *due || *ready <= start || end <= *ready)
    }

    pub(super) fn rank<N>(&self, pending: &ScheduledJob<N>, now: Duration) -> Rank {
        let last = self.last_reads.get(pending.job.resource.as_str());
        if self.pools_turn_is_over_at(pending).is_some_and(|at| at <= now) {
            Rank::Overdue
        } else if pending.is_expiring(now) {
            Rank::Expiring
        } else if last.and_then(|last| last.owes_turn_at(&pending.job.schedule)).is_some_and(|at| at <= now) {
            Rank::Owed
        } else if matches!(pending.job.schedule.collection, ScheduledCollection::QueryHistory { .. })
            && pending.opening_deadline().is_some_and(|at| at <= now)
        {
            Rank::TopQueries
        } else if pending.late_at().is_some_and(|at| at <= now) {
            pending.rank().max(Rank::Late)
        } else {
            pending.rank()
        }
    }

    /// Poll deadlines have already been protected at admission. Within a rank, age the work
    /// that fits until even a cold catalog outranks a newly due history step.
    /// Within the same priority, give the next database a turn before repeating a busy one.
    /// Of the reads that are owed a turn, the one that has waited longest gets it. Of the polls that are due, the one
    /// that would be too late first.
    pub(super) fn urgency<N>(&self, left: &ScheduledJob<N>, right: &ScheduledJob<N>, now: Duration) -> Ordering {
        let last = |pending: &ScheduledJob<N>| self.last_turn.get(pending.job.target.as_str());
        let rank = self.rank(left, now);
        rank.cmp(&self.rank(right, now))
            .then_with(|| match rank {
                Rank::Poll => right.latest_start(right.due).cmp(&left.latest_start(left.due)),
                Rank::Expiring => right.loses_at.cmp(&left.loses_at),
                Rank::Owed | Rank::Overdue => left.in_line_for(now).cmp(&right.in_line_for(now)),
                Rank::Late => left.periods_late(now).total_cmp(&right.periods_late(now)),
                _ => left.priority(now).cmp(&right.priority(now)),
            })
            .then_with(|| last(right).cmp(&last(left)))
            .then_with(|| left.in_line_for(now).cmp(&right.in_line_for(now)))
            .then_with(|| right.turn.cmp(&left.turn))
    }
}

impl<N> ScheduledJob<N> {
    fn rank(&self) -> Rank {
        if ScheduleClass::for_schedule(&self.job.schedule) == ScheduleClass::Incident {
            Rank::Poll
        } else if self.continuation == Some(NextBatch::TopQueries) {
            Rank::TopQueries
        } else {
            Rank::Rest
        }
    }

    /// None for a poll, and for a read that is so long that it could cost each poll more than one turn.
    fn late_at(&self) -> Option<Duration> {
        let schedule = &self.job.schedule;
        let short =
            ScheduleClass::for_schedule(schedule) == ScheduleClass::Background && ScheduleClass::short_batch(schedule);
        let was_due = Moment::ago(self.late_by, self.due);
        short.then(|| was_due.plus(longest_wait(schedule.every_seconds)).max(self.due))
    }

    /// The same deadline governs when a read can fit beside a poll and when another batch must leave it a turn.
    fn opening_deadline(&self) -> Option<Duration> {
        self.late_at().map(|at| at.saturating_add(poll_gaps::looks_for(&self.job.schedule)))
    }

    /// A refused read stays due, but the others that wait for the same load have their turn before its next one. Perhaps
    /// the source refuses only this one.
    pub(super) fn in_line_since(&self) -> Duration {
        self.due.max(self.refused_at)
    }

    /// With the time that it had waited when this run began, unless it had its turn since then.
    fn in_line_for(&self, now: Duration) -> Duration {
        let earlier = if self.refused_at > self.due { Duration::ZERO } else { self.late_by };
        now.saturating_sub(self.in_line_since()).saturating_add(earlier)
    }

    fn periods_late(&self, now: Duration) -> f64 {
        self.in_line_for(now).as_secs_f64() / f64::from(self.job.schedule.every_seconds)
    }

    /// Reserve a turn for each source at startup and for the counters that precede plan batches.
    /// Begin prioritizing these at half a period overdue, leaving room for other databases in the pool.
    fn priority(&self, now: Duration) -> (Duration, u128) {
        let schedule = &self.job.schedule;
        let regular = u64::from(schedule.every_seconds);
        let overdue = self.in_line_for(now);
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
        let polls = self.jobs.iter().filter(|job| peer(job) && !self.is_held(&job.job));
        let turns = self.turns_past_load();
        let mut polls = polls.map(|job| self.ready_in_turn_at(job, &turns));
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
                    && !self.is_held(&job.job)
                    && ScheduleClass::for_schedule(schedule) == ScheduleClass::Background
                    && self.periodic_ready_at(job) <= now
            })
            .map(|job| native_reservation(&job.job.schedule.budget))
            .chain(focus)
            .max()
    }

    /// While a read or a question is about to go before the polls, they don't extend the rest before it. Otherwise costly
    /// polls could put it off for ever. A question that follows its poll doesn't wait for that rest.
    pub(super) fn is_taking_turn(&self, resource: &str, now: Duration) -> bool {
        let Some(pool) = self.resources.get(resource) else { return false };
        let last = pool.last_reads;
        let mut questions = self.focused.values().filter(|pending| {
            pending.job.resource == resource
                && pending.status == FocusStatus::Pending
                && pool.pressure.rests_until(self.asked(&pending.job)) <= now
                && !self.holds(resource, &pending.job.target)
        });
        let goes_first = |pending: &FocusedAdmission| last.question_goes_first_at(pending).is_some_and(|at| at <= now);
        questions.any(goes_first)
            || self
                .jobs
                .iter()
                .filter(|job| job.job.resource == resource && job.due <= now && !self.is_held(&job.job))
                .filter(|job| job.load_allows_at(&pool.pressure) <= now)
                .any(|job| last.goes_before_polls_at(&job.job.schedule).is_some_and(|at| at <= now))
    }

    pub(super) fn periodic_deadlines(&self) -> PeriodicDeadlines<'_> {
        let turns = self.turns_past_load();
        let mut deadlines = PeriodicDeadlines { free_by: self.free_by(&turns), ..Default::default() };
        for (resource, pool) in &self.resources {
            deadlines.last_reads.insert(resource.as_str(), pool.last_reads);
        }
        for pending in self.jobs.iter().filter(|pending| !self.is_held(&pending.job)) {
            let ready = self.ready_in_turn_at(pending, &turns);
            let due = ready.max(pending.protected_deadline);
            let class = ScheduleClass::for_schedule(&pending.job.schedule);
            if pending.attempts > 0 {
                let last = deadlines.last_turn.entry(pending.job.target.as_str()).or_default();
                *last = (*last).max(pending.turn);
            }
            deadlines.periodic.protect(&pending.job.resource, due, class.after_focus());
            if class == ScheduleClass::Incident {
                if pending.due < ready {
                    deadlines.resting_polls.push([pending.due, ready]);
                }
                deadlines.incidents.protect(&pending.job.resource, due, ScheduleClass::poll_gap());
            } else if !ScheduleClass::short_batch(&pending.job.schedule) {
                deadlines.heavy.protect(&pending.job.resource, due, RESOURCE_GAP);
            }
        }
        deadlines.past_load = turns;
        deadlines
    }

    fn poll_schedules(&self) -> impl Iterator<Item = &FleetSchedule<N>> {
        self.jobs
            .iter()
            .filter(|pending| !self.is_held(&pending.job))
            .map(|pending| &pending.job.schedule)
            .filter(|schedule| ScheduleClass::for_schedule(schedule) == ScheduleClass::Incident)
    }

    /// The period of the polls that run the most often, in seconds. The free time between them comes back after it.
    pub(super) fn poll_round(&self) -> Option<u32> {
        self.poll_schedules().map(|poll| poll.every_seconds).min()
    }

    /// Whether a read of this size fits between the polls at all. All reads share one slot, so the polls of every pool
    /// count, and their timers move until the free time of a round is in one place.
    pub fn leaves_gap(&self, budget: &CollectionBudget) -> bool {
        let Some(round) = self.poll_round() else { return true };
        let rest = ScheduleClass::poll_gap();
        let busy = self
            .poll_schedules()
            .map(|poll| (ScheduleClass::healthy_step(poll) + rest).saturating_mul(round) / poll.every_seconds)
            .fold(Duration::ZERO, Duration::saturating_add);
        busy.saturating_add(native_reservation(budget)).saturating_add(rest) <= Duration::from_secs(u64::from(round))
    }

    /// The deadlines of one look at the queue, with the start of the next follow-up that hurries.
    pub(super) fn deadlines(&self, now: Duration, allowed: &impl Fn(&FocusedJob) -> bool) -> PeriodicDeadlines<'_> {
        let mut deadlines = self.periodic_deadlines();
        deadlines.next_without_turn = self.next_poll_without_turn(&deadlines.past_load);
        deadlines.a_poll_is_waiting = deadlines.next_without_turn.is_some_and(|due| due <= now);
        deadlines.a_question_was_last = self.last_question() > self.last_other_turn();
        deadlines.a_question_is_waiting = !deadlines.a_question_was_last && self.a_question_is_waiting(now, allowed);
        deadlines.followup = self
            .focused
            .values()
            .filter(|pending| self.may_hurry(pending))
            .filter_map(|pending| self.focus_admission_at(pending, now, allowed, &deadlines))
            .min();
        deadlines
    }

    /// Once the first possible start misses a poll, a later start cannot fit either.
    /// Both waiting and taking must yield to that poll instead of spinning on overdue work.
    /// Only a read that has waited too long doesn't have to fit.
    pub(super) fn periodic_admission_at(
        &self,
        pending: &ScheduledJob<N>,
        now: Duration,
        deadlines: &PeriodicDeadlines,
    ) -> Option<Duration> {
        let job = &pending.job;
        if self.is_held(job) {
            return None;
        }
        let at = self.ready_in_turn_at(pending, &deadlines.past_load).max(now);
        if ScheduleClass::for_schedule(&job.schedule) == ScheduleClass::Incident {
            return Some(at);
        }
        let reservation = native_reservation(&job.schedule.budget);
        // A row of incidents doesn't hold back a read that its pool owes a turn or that is about to lose data, if they
        // wait no longer than a poll may.
        let is_owed = matches!(deadlines.rank(pending, at), Rank::Owed | Rank::Expiring | Rank::Overdue);
        let holds_up = if is_owed { poll_gaps::HOLDS_UP } else { Duration::ZERO };
        if deadlines.leaves_followup(at, reservation, holds_up)
            && deadlines.incidents.permits(&job.resource, at, reservation)
        {
            return Some(at);
        }
        let last = deadlines.last_reads.get(job.resource.as_str())?;
        let pools_turn = last.owes_turn_at(&job.schedule).filter(|_| ScheduleClass::short_batch(&job.schedule));
        let pools_turn = pools_turn.map(|turn| turn.max(at));
        // The costliest queries of an hour don't have to be late first, and what is about to lose data doesn't either.
        let looks_from = if pending.rank() == Rank::TopQueries { Some(pending.due) } else { pending.late_at() };
        let expires_from = pending.expires_from(at).map(|from| from.max(pending.due));
        let looks_from = looks_from.map(|late| expires_from.map_or(late, |from| from.min(late)));
        let own_turn = looks_from.map(|turn| turn.max(at));
        let own_turn = own_turn.filter(|at| {
            deadlines.leaves_followup(*at, reservation, holds_up) && deadlines.leaves_resting_polls(*at, reservation)
        });
        let turn = pools_turn.into_iter().chain(own_turn).min()?;
        let takes = pending.expected();
        let start = if deadlines.leaves_polls(turn, takes) {
            turn
        } else {
            let anyway = turn.max(deadlines.starts_anyway_at(pending)?);
            Some(anyway).filter(|start| !deadlines.holds_up_twice(*start, takes))?
        };
        if deadlines.leaves_followup(start, takes, poll_gaps::HOLDS_UP) {
            return Some(start);
        }
        deadlines.goes_before_question_at(pending).map(|first| first.max(start))
    }
}
