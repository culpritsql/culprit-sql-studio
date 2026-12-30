//! A poll that starts late doesn't see what began and ended before it. All reads share one slot, so a read that may
//! start although a poll comes soon asks here whether every poll behind it would still be in time.
use super::{
    CollectionBudget, Due, Duration, FleetSchedule, FocusStatus, FocusedAdmission, FocusedJob, Outcome, OutcomeKind,
    ScheduleClass, ScheduledCollection, ScheduledJob, Scheduler, native_reservation, pressure::TurnsPastLoad,
};

/// How long a read that finds no such place goes on looking for one. Then it starts anyway, or it never would beside
/// costly polls. Query history can't wait that long: it names the costliest queries of the hour that has just closed.
/// Chosen, not measured.
const LOOKS_FOR: Duration = Duration::from_secs(600);
/// Its pool has already waited for eight minutes, and a read that was due all the time has looked for the last two.
pub(super) const POOL_LOOKS_FOR: Duration = Duration::from_secs(120);
const HISTORY_LOOKS_FOR: Duration = Duration::from_secs(120);
/// Beside polls that leave openings a question has started long before. Chosen, not measured.
pub(super) const QUESTION_LOOKS_FOR: Duration = Duration::from_secs(120);
/// A read may hold up a question about a live request for as long as a poll of each minute.
pub(super) const HOLDS_UP: Duration = lateness(60);

/// How much later than its period a poll may start after its last start: 15 seconds for a poll of each minute.
const fn lateness(every_seconds: u32) -> Duration {
    Duration::from_millis(every_seconds as u64 * 250)
}

/// The next one can take longer than all before it, so a quarter is added.
fn likely(longest: Option<Duration>, budget: &CollectionBudget) -> Duration {
    let most = native_reservation(budget);
    longest.map_or(most, |longest| (longest * 5 / 4).min(most))
}

pub(super) fn looks_for<N>(schedule: &FleetSchedule<N>) -> Duration {
    match schedule.collection {
        ScheduledCollection::QueryHistory { .. } => HISTORY_LOOKS_FOR,
        _ => LOOKS_FOR,
    }
}

impl<N> ScheduledJob<N> {
    /// A refused read held nobody up, but a refused poll has had its turn.
    pub(super) fn had_turn(&mut self, kind: OutcomeKind, started: Duration, elapsed: Duration) {
        if matches!(kind, OutcomeKind::Pressure) {
            self.refused_at = started.saturating_add(elapsed);
        }
        let is_poll = ScheduleClass::for_schedule(&self.job.schedule) == ScheduleClass::Incident;
        let ran = match kind {
            OutcomeKind::NoRoom | OutcomeKind::NotStarted | OutcomeKind::Skipped { .. } => return,
            // The others that are due go first now.
            OutcomeKind::Pressure | OutcomeKind::AdmissionExpired => false,
            _ => true,
        };
        if ran || is_poll {
            self.last_start = Some(started);
        }
        // A poll that couldn't start in time held the slot for as long, and it does so again if it can't the next time.
        let expired = is_poll && matches!(kind, OutcomeKind::AdmissionExpired);
        if ran || expired {
            self.longest = self.longest.max(elapsed);
            self.is_measured |= expired || matches!(kind, OutcomeKind::Complete);
        }
        if matches!(kind, OutcomeKind::Complete) {
            self.took = Some(elapsed);
        }
    }

    /// How long it holds the slot. Until a read is complete, nobody knows that, so it counts as the longest that it may
    /// take.
    pub(super) fn expected(&self) -> Duration {
        likely(self.longest(), &self.job.schedule.budget)
    }

    fn longest(&self) -> Option<Duration> {
        self.is_measured.then_some(self.longest).or(self.took.map(|took| took.max(self.longest)))
    }

    /// The latest start that leaves no gap. A poll that is ready only after that waits for its pool, not for the slot.
    pub(super) fn latest_start(&self, ready: Duration) -> Duration {
        let every = self.job.schedule.every_seconds;
        // Before its first start in this run, only the next one is known.
        let next = self.last_start.map_or(self.due, |last| last.saturating_add(Duration::from_secs(u64::from(every))));
        next.saturating_add(lateness(every)).max(ready)
    }
}

impl<N: Clone + Eq> Scheduler<N> {
    /// Like `expected`, for a question.
    pub(super) fn question_takes(&self, job: &FocusedJob) -> Duration {
        likely(self.questions.get(&job.recipe_id).copied(), &job.budget)
    }

    pub(super) fn asked_for(&mut self, key: &str, outcome: &Outcome, elapsed: Duration) {
        let asked = !outcome.kind().sent_nothing();
        if let Some(pending) = self.focused.get(key).filter(|_| asked) {
            let longest = self.questions.entry(pending.job.recipe_id.clone()).or_default();
            *longest = (*longest).max(elapsed);
        }
    }

    /// Whether this question asks about a lock wait that the last poll of its database found, and no other one has asked
    /// since then. It doesn't wait for the whole rest after that poll, and it may go before the polls that are due if all
    /// of them still start in time. Not while a load may still be too high: each refusal puts the next look at the load
    /// off, and a deadlock poll has to get through in between.
    pub(super) fn follows_its_poll(&self, question: &FocusedAdmission) -> bool {
        let is_first = question.live().is_some_and(|live| live.before_polls) && self.may_hurry(question);
        if !is_first {
            return false;
        }
        let target = &question.job.target;
        let polls = self.jobs.iter().filter(|pending| {
            pending.job.target == *target
                && matches!(pending.job.schedule.collection, ScheduledCollection::Activity { .. })
        });
        let polled = polls.filter_map(|pending| pending.last_start).max();
        polled > self.asked_before_polls.get(target).copied()
    }

    /// When the first poll is due that hasn't had a turn since the last read of another kind or the last question started.
    pub(super) fn next_poll_without_turn(&self, turns: &TurnsPastLoad<'_>) -> Option<Duration> {
        let is_poll =
            |pending: &&ScheduledJob<N>| ScheduleClass::for_schedule(&pending.job.schedule) == ScheduleClass::Incident;
        let other = self.jobs.iter().filter(|pending| !is_poll(pending)).filter_map(|pending| pending.last_start).max();
        let other = self.last_question().max(other)?;
        let without_turn = self.polls().filter(|pending| pending.last_start.is_none_or(|last| last < other));
        without_turn.map(|pending| self.ready_in_turn_at(pending, turns)).min()
    }

    /// Whether a first question about a live request has rested and would go before the polls in the end. A longer one
    /// never does that, so nothing may wait for it.
    pub(super) fn a_question_is_waiting(&self, now: Duration, allowed: &impl Fn(&FocusedJob) -> bool) -> bool {
        self.focused.values().any(|pending| {
            let job = &pending.job;
            pending.status == FocusStatus::Pending
                && self.may_hurry(pending)
                && ScheduleClass::bounded(&job.budget)
                && self.focus_ready_at(pending) <= now
                && !self.holds(&job.resource, &job.target)
                && allowed(job)
        })
    }

    /// When the last question of any pool started in this run.
    pub(super) fn last_question(&self) -> Option<Duration> {
        self.resources.values().filter_map(|pool| pool.last_reads.question).max()
    }

    /// When a read of another kind last had its turn, also one that the server's load refused.
    pub(super) fn last_other_turn(&self) -> Option<Duration> {
        self.resources.values().filter_map(|pool| pool.last_reads.read).max()
    }

    /// What `has_time_for` and `leaves` need to know about the reads. One that has looked for an opening long enough starts
    /// although a poll could be too late, and a question does so too. Other work that never ends could use every opening
    /// until then, and all polls would wait for the whole read. So it leaves the last opening before that. `fits` is asked
    /// only about what could start now.
    pub fn look_ahead(
        &mut self,
        now: Duration,
        allowed: impl Fn(&FocusedJob) -> bool,
        fits: impl Fn(Due<'_, N>) -> bool,
    ) {
        self.other_work_ends = self.leaves_opening_until(now, &allowed, &fits);
    }

    fn leaves_opening_until(
        &self,
        now: Duration,
        allowed: &impl Fn(&FocusedJob) -> bool,
        fits: &impl Fn(Due<'_, N>) -> bool,
    ) -> Option<Duration> {
        let deadlines = self.deadlines(now, allowed);
        let free_by = self.free_by(&deadlines.past_load)?;
        // The next opening is over a round after this one.
        let next_is_over = free_by.saturating_add(Duration::from_secs(self.poll_round()?.into()));
        let needs_this_one = |anyway: Option<Duration>| anyway.is_some_and(|at| at <= next_is_over);
        let reads = self.jobs.iter().filter(|pending| needs_this_one(deadlines.starts_anyway_at(pending)));
        let reads = reads.filter_map(|pending| {
            let at = self.periodic_admission_at(pending, now, &deadlines)?;
            (at > now || fits(Due::Scheduled(&pending.job.schedule))).then(|| (at, pending.expected()))
        });
        let questions =
            self.focused.values().filter(|pending| needs_this_one(deadlines.question_goes_first_at(pending)));
        let questions = questions.filter_map(|pending| {
            let at = self.focus_admission_at(pending, now, allowed, &deadlines)?;
            (at > now || fits(Due::Focused(&pending.job))).then(|| (at, self.question_takes(&pending.job)))
        });
        reads.chain(questions).map(|(at, takes)| at.max(free_by.saturating_sub(takes))).min()
    }

    /// When work besides the reads has to be over, so that every poll behind it still starts in time.
    fn other_work_ends(&self) -> Option<Duration> {
        let latest = self.latest_poll(&self.turns_past_load())?;
        Some(self.other_work_ends.map_or(latest, |ends| ends.min(latest)))
    }

    /// Whether the collector can work for so long on something else, and every poll behind it still starts in time. A poll
    /// that is due goes first.
    pub fn has_time_for(&self, now: Duration, takes: Duration) -> bool {
        !self.until_next_poll(now).is_zero()
            && self.other_work_ends().is_none_or(|ends| now.saturating_add(takes) <= ends)
    }

    fn polls(&self) -> impl Iterator<Item = &ScheduledJob<N>> {
        let is_poll =
            |pending: &&ScheduledJob<N>| ScheduleClass::for_schedule(&pending.job.schedule) == ScheduleClass::Incident;
        self.jobs.iter().filter(is_poll).filter(|pending| !self.is_held(&pending.job))
    }

    /// How long other work may hold the slot from now on, so that every poll still starts in time. Where the polls leave no
    /// time at all, it may take as long as the longest of them. It uses the same disk, and otherwise it would never be
    /// done on a slow one.
    pub fn leaves(&self, now: Duration) -> Duration {
        let longest = self.polls().filter_map(ScheduledJob::longest).max().unwrap_or_default();
        self.other_work_ends().map_or(Duration::MAX, |ends| ends.saturating_sub(now).max(longest))
    }

    /// When the slot has to be free again after a read. Its pool rests before its next poll.
    pub(super) fn free_by(&self, turns: &TurnsPastLoad<'_>) -> Option<Duration> {
        self.latest_poll(turns).map(|latest| latest.saturating_sub(ScheduleClass::poll_gap()))
    }

    /// When the next poll has to start, so that none of them starts too late. They run one after the other, so each one
    /// also has to leave the time that the next ones need.
    fn latest_poll(&self, turns: &TurnsPastLoad<'_>) -> Option<Duration> {
        let ready = self.polls().map(|pending| (self.ready_in_turn_at(pending, turns), pending));
        let mut polls = ready.collect::<Vec<_>>();
        polls.sort_by_key(|(ready, pending)| (*ready, pending.turn));
        let mut following: Option<(Duration, &str)> = None;
        for (ready, pending) in polls.into_iter().rev() {
            let resource = pending.job.resource.as_str();
            let mut latest = pending.latest_start(ready);
            if let Some((next, its_resource)) = following {
                let takes = pending.longest().unwrap_or_else(|| ScheduleClass::healthy_step(&pending.job.schedule));
                let rest = if its_resource == resource { ScheduleClass::poll_gap() } else { Duration::ZERO };
                latest = latest.min(next.saturating_sub(takes + rest));
            }
            following = Some((latest.max(ready), resource));
        }
        following.map(|(latest, _)| latest)
    }
}
