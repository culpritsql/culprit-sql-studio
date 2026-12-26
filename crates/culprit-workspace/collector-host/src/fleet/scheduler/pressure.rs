//! A server that is too busy refuses a read before its real work. That is no failure of the read, so it stays due and
//! waits only for the load that was too high: one resource of its database, of its pool or of the server.
//!
//! While a load is too high, one poll a minute asks whether that is over. Every other read that adds to it rests longer
//! after each refusal. Only a read whose source measured the same load and found it low enough ends the rest.
//!
//! A read that adds nothing to the resource goes on, so the question about a shortage is asked while it lasts. If nobody
//! knows which resource it was, every read waits.
//!
//! An activity poll measures nothing, so it proves nothing about a load, and it goes on every minute. Only when the
//! server refuses an activity poll itself, because its pool is full, the others wait for the next try as well.
use super::deadlines::OWED_AFTER;
use super::{
    BTreeMap, Delay, Duration, FocusedJob, LastReads, MAX_FAILURE_DELAY, MIN_RESOURCE_GAP_SECONDS, Moment, OutcomeKind,
    RESOURCE_GAP, ResourceAdmission, Result, ScheduleClass, ScheduledCollection, ScheduledJob, Scheduler,
    failure_delay,
};
use crate::fleet::admission_state::{Load, RestState};
use culprit_model::{LimitedResource, MeasuredLoad, MeasurementScope};
use culprit_protocol::recipes::ReadUse;

/// A refusal so long after the end of a rest is about something new. Where no read measures the load, only the time can
/// show that.
const FORGOTTEN_AFTER: Duration = MAX_FAILURE_DELAY;

/// What the source's own check of its load said about a read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadCheck {
    /// What was too high. None if the source refused the read and didn't say.
    pub refused_by: Option<RefusedBy>,
    /// Every load that the source measured before it let the read go on, and that was low enough.
    pub passed: Vec<MeasuredLoad>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefusedBy {
    pub scope: MeasurementScope,
    /// None if a number was missing, so nobody knows whether this load is too high.
    pub resource: Option<LimitedResource>,
}

impl LoadCheck {
    pub(super) fn is_measured(&self) -> bool {
        self.refused_by.is_some() || !self.passed.is_empty()
    }
}

/// Why reads rest: a load, and the resource of it that was too high, if that is known.
type Cause = (Load, Option<LimitedResource>);

#[derive(Clone)]
struct Rest {
    refusals: u32,
    /// Whether a read was refused that asks for no load, so that no other one can go on either.
    holds_all: bool,
    /// When the next poll may ask.
    next_try: Duration,
    /// Until then nothing else does.
    until: Duration,
    /// Until then another refusal makes the next rest longer.
    remembered: Duration,
}

impl Rest {
    fn renew(&mut self, now: Duration) {
        self.until = self.until.max(now.saturating_add(failure_delay(MIN_RESOURCE_GAP_SECONDS, self.refusals)));
        self.remembered = self.until.saturating_add(FORGOTTEN_AFTER);
    }

    fn is_remembered(&self, now: Duration) -> bool {
        now <= self.remembered
    }

    /// Two rests turned out to have one cause.
    fn join(&mut self, other: &Self) {
        self.refusals = self.refusals.max(other.refusals);
        self.holds_all |= other.holds_all;
        self.next_try = self.next_try.max(other.next_try);
        self.until = self.until.max(other.until);
        self.remembered = self.remembered.max(other.remembered);
    }
}

/// The loads that were too high when a read of this pool last measured them.
#[derive(Clone, Default)]
pub(super) struct Pressure {
    rests: BTreeMap<Cause, Rest>,
    /// Since when a load concerns the whole pool. Not saved, like the times of the last reads.
    since: Option<Duration>,
}

impl Pressure {
    fn latest(&self, read: AskedRead<'_>, end: impl Fn(&Rest) -> Duration) -> Duration {
        let rests = self.rests.iter().filter(|(cause, _)| read.waits_for(cause));
        rests.map(|(_, rest)| end(rest)).max().unwrap_or_default()
    }

    /// From when on this may be asked, if it is a question or any read that isn't a poll.
    pub fn rests_until(&self, read: AskedRead<'_>) -> Duration {
        self.latest(read, |rest| rest.until)
    }

    /// Whether a load that this read adds to was too high, and no read has measured since that it is low enough.
    pub fn is_high(&self, read: AskedRead<'_>) -> bool {
        self.rests.keys().any(|cause| read.waits_for(cause))
    }

    /// When this poll may start.
    pub(super) fn next_poll(&self, read: AskedRead<'_>) -> Duration {
        self.latest(read, |rest| if read.has_check || rest.holds_all { rest.next_try } else { Duration::ZERO })
    }

    fn refused(&mut self, by: Option<RefusedBy>, read: AskedRead<'_>, now: Duration) {
        let own = Load::Database(read.target.to_owned());
        let mut cause = match by {
            Some(RefusedBy { scope: MeasurementScope::Database, resource }) => (own, resource),
            Some(RefusedBy { scope: MeasurementScope::Pool, resource }) => (Load::Pool, resource),
            Some(RefusedBy { scope: MeasurementScope::Server, resource }) => (Load::Server, resource),
            _ if self.rests.keys().any(|(load, _)| *load == own) => (own, None),
            _ => (Load::Unmeasured(read.target.to_owned()), None),
        };
        // A read that is refused for what it doesn't rest for would be refused again at once. So its cause counts as
        // unknown.
        if !read.waits_for(&cause) {
            cause.1 = None;
        }
        let before = self.refusals_before(&cause, read.target);
        if cause.1.is_some() {
            self.is_known_now(read, |load| *load == cause.0);
        }
        let first = Rest { refusals: 0, holds_all: false, next_try: now, until: now, remembered: now };
        let rest = self.rests.entry(cause).or_insert(first);
        rest.holds_all |= !read.has_check;
        rest.refusals = rest.refusals.max(before).saturating_add(1);
        rest.renew(now);
        self.since = self.since.or(self.concerns_all().then_some(now));
        self.tried(read, now);
    }

    /// How often reads were refused for what can be the same as this. Without a number it can be any resource, and the
    /// same load each time, whichever database was refused.
    fn refusals_before(&self, (load, resource): &Cause, target: &str) -> u32 {
        let is_new_unmeasured = matches!(load, Load::Unmeasured(_));
        let may_be_same = |(known, of): &Cause| match known {
            Load::Unmeasured(own) => is_new_unmeasured || own == target,
            known => known == load && (of == resource || of.is_none() || resource.is_none()),
        };
        let before = self.rests.iter().filter(|(cause, _)| may_be_same(cause));
        before.map(|(_, rest)| rest.refusals).max().unwrap_or_default()
    }

    /// The result says since when the whole pool had rested, if nothing remembered makes it rest any more.
    fn forget(&mut self, now: Duration) -> Option<Duration> {
        self.rests.retain(|_, rest| rest.is_remembered(now));
        self.ended()
    }

    fn ended(&mut self) -> Option<Duration> {
        if self.concerns_all() { None } else { self.since.take() }
    }

    fn concerns_all(&self) -> bool {
        self.rests.keys().any(|(load, _)| !matches!(load, Load::Database(_)))
    }

    fn held(&mut self, read: AskedRead<'_>) -> impl Iterator<Item = &mut Rest> {
        self.rests.iter_mut().filter(move |(cause, _)| read.waits_for(cause)).map(|(_, rest)| rest)
    }

    /// A read has ended that could have shown that a load is lower. It didn't, so the next poll asks in a minute.
    fn tried(&mut self, read: AskedRead<'_>, now: Duration) {
        self.held(read).for_each(|rest| rest.next_try = now.saturating_add(RESOURCE_GAP));
    }

    /// The server had refused even reads that ask for no load, and this one got no answer. That doesn't show that there is
    /// room again, so whichever database is next waits for its minute.
    fn unanswered(&mut self, target: &str, now: Duration) {
        for (_, rest) in self.rests.iter_mut().filter(|((load, _), rest)| rest.holds_all && load.concerns(target)) {
            rest.next_try = now.saturating_add(RESOURCE_GAP);
        }
    }

    /// Such a read wasn't a poll, so the others behind it rest as long as after the last refusal.
    fn renewed(&mut self, read: AskedRead<'_>, now: Duration) {
        self.held(read).for_each(|rest| rest.renew(now));
    }

    /// A read is complete that asked for no load. So the server still takes reads, however high its load is.
    fn answered(&mut self, target: &str) {
        for (_, rest) in self.rests.iter_mut().filter(|((load, _), _)| load.concerns(target)) {
            rest.holds_all = false;
        }
    }

    /// The source of this read has measured its loads, `these` among them. So nobody has to guess any more why the same
    /// database was refused before, or whether one of these loads is too high.
    fn is_known_now(&mut self, read: AskedRead<'_>, these: impl Fn(&Load) -> bool) {
        let is_own = |load: &Load| matches!(load, Load::Database(own) | Load::Unmeasured(own) if own == read.target);
        self.rests.retain(|(load, resource), _| resource.is_some() || !is_own(load) && !these(load));
    }

    /// Ends the rests that these measurements were about. The result says since when the whole pool had rested, if it
    /// may go on now.
    fn passed(&mut self, measured: &[MeasuredLoad], read: AskedRead<'_>) -> Option<Duration> {
        let is_about = |load: &Load, scope: MeasurementScope| match load {
            Load::Database(own) => scope == MeasurementScope::Database && own == read.target,
            Load::Pool => scope == MeasurementScope::Pool,
            Load::Server => scope == MeasurementScope::Server,
            Load::Unmeasured(_) => false,
        };
        self.is_known_now(read, |load| measured.iter().any(|low| is_about(load, low.scope)));
        self.rests.retain(|(load, resource), _| {
            !measured.iter().any(|low| is_about(load, low.scope) && *resource == Some(low.resource))
        });
        self.concern_only_their_own();
        self.ended()
    }

    /// If another database can be read, the refusals without a number concern only the one that got them.
    fn concern_only_their_own(&mut self) {
        for ((load, resource), rest) in std::mem::take(&mut self.rests) {
            let load = match load {
                Load::Unmeasured(own) => Load::Database(own),
                known => known,
            };
            self.rests.entry((load, resource)).and_modify(|known| known.join(&rest)).or_insert(rest);
        }
    }

    pub fn state(&self, now: Duration) -> Result<Vec<RestState>> {
        let state = |((load, resource), rest): (&Cause, &Rest)| -> Result<RestState> {
            Ok(RestState {
                load: load.clone(),
                resource: *resource,
                refusals: rest.refusals,
                holds_all: rest.holds_all,
                next_try_ms: Delay::remaining_ms(rest.next_try, now)?,
                until_ms: Delay::remaining_ms(rest.until, now)?,
                remembered_ms: Delay::remaining_ms(rest.remembered, now)?,
            })
        };
        self.rests.iter().filter(|(_, rest)| rest.is_remembered(now)).map(state).collect()
    }

    /// `end` turns a saved wait into its end in this run and refuses one that is longer than its limit.
    pub fn restore(
        saved: &[RestState],
        now: Duration,
        end: impl Fn(u64, Duration) -> Result<Duration>,
    ) -> Result<Self> {
        let rest = |saved: &RestState| {
            let next_try = end(saved.next_try_ms, RESOURCE_GAP)?;
            let until = end(saved.until_ms, MAX_FAILURE_DELAY)?;
            let remembered = end(saved.remembered_ms, MAX_FAILURE_DELAY + FORGOTTEN_AFTER)?;
            let RestState { refusals, holds_all, .. } = *saved;
            Ok(((saved.load.clone(), saved.resource), Rest { refusals, holds_all, next_try, until, remembered }))
        };
        let mut pressure = Self { rests: saved.iter().map(rest).collect::<Result<_>>()?, since: None };
        pressure.since = pressure.concerns_all().then_some(now);
        Ok(pressure)
    }

    #[cfg(test)]
    pub fn refusals(&self) -> Vec<(&Load, Option<LimitedResource>, u32)> {
        self.rests.iter().map(|((load, resource), rest)| (load, *resource, rest.refusals)).collect()
    }
}

/// A read that waits for the loads of its pool, or that tells something about them.
#[derive(Clone, Copy)]
pub(super) struct AskedRead<'a> {
    pub target: &'a str,
    /// What it adds to.
    pub uses: ReadUse,
    pub is_poll: bool,
    /// Whether its source looks at the load before it.
    pub has_check: bool,
}

impl AskedRead<'_> {
    /// Whether it shares this load and rests for what was too high. If nobody knows what that was, every read rests.
    fn waits_for(&self, (load, resource): &Cause) -> bool {
        load.concerns(self.target) && resource.is_none_or(|resource| self.uses.waits_for(resource))
    }
}

impl ResourceAdmission {
    pub(super) fn learn(&mut self, kind: OutcomeKind, load: &LoadCheck, read: AskedRead<'_>, now: Duration) {
        let forgotten = self.pressure.forget(now);
        match kind {
            OutcomeKind::Pressure => self.pressure.refused(load.refused_by, read, now),
            _ if !load.passed.is_empty() => {
                if let Some(since) = self.pressure.passed(&load.passed, read).or(forgotten) {
                    self.last_reads.rested(since, now);
                }
            }
            OutcomeKind::Complete => self.pressure.answered(read.target),
            OutcomeKind::LocalFailure
            | OutcomeKind::NotReady
            | OutcomeKind::Stopped
            | OutcomeKind::Unanswered
            | OutcomeKind::DatabaseUnavailable
                if read.has_check =>
            {
                self.pressure.tried(read, now);
                if !read.is_poll {
                    self.pressure.renewed(read, now);
                }
            }
            OutcomeKind::Unanswered | OutcomeKind::DatabaseUnavailable => self.pressure.unanswered(read.target, now),
            // Nothing was sent, or the whole pool waits for as long anyway.
            _ => {}
        }
    }
}

impl LastReads {
    /// After a rest the pool may owe its reads a turn, but the polls that waited as well go first. A read goes before
    /// them only if it had waited too long without the rest.
    fn rested(&mut self, since: Duration, now: Duration) {
        for last in [&mut self.query_history, &mut self.others] {
            let at_most = last.age(since).max(OWED_AFTER);
            *last = Moment::ago(last.age(now).min(at_most), now);
        }
    }
}

impl<N: Clone + Eq> Scheduler<N> {
    /// Remember what this read adds to. Without that, it waits for every load.
    pub fn read_uses(&mut self, key: &str, uses: ReadUse) -> Result<()> {
        let index = self.static_index(key)?;
        self.jobs[index].uses = uses;
        Ok(())
    }

    /// The same for all questions, by their recipe. A recipe that isn't here adds to every load.
    pub fn question_uses(&mut self, uses: BTreeMap<String, ReadUse>) {
        self.question_uses = uses;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn use_of_read(&self, key: &str) -> ReadUse {
        self.jobs[self.static_index(key).unwrap()].uses
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn use_of_question(&self, recipe_id: &str) -> Option<ReadUse> {
        self.question_uses.get(recipe_id).copied()
    }

    pub(super) fn asked<'a>(&self, question: &'a FocusedJob) -> AskedRead<'a> {
        let uses = self.question_uses.get(&question.recipe_id).copied().unwrap_or(ReadUse::EVERYTHING);
        AskedRead { target: &question.target, uses, is_poll: false, has_check: true }
    }

    pub(super) fn load_allows_at(&self, pending: &ScheduledJob<N>) -> Duration {
        let pool = self.resources.get(&pending.job.resource);
        pool.map_or(Duration::ZERO, |pool| pending.load_allows_at(&pool.pressure))
    }
}

impl<N> ScheduledJob<N> {
    /// Before its first answer, every read but an activity poll is taken for one whose source checks its load.
    pub(super) fn may_have_load_check(collection: &ScheduledCollection<N>) -> bool {
        !matches!(collection, ScheduledCollection::Activity { .. })
    }

    pub(super) fn asked(&self) -> AskedRead<'_> {
        let is_poll = ScheduleClass::for_schedule(&self.job.schedule) == ScheduleClass::Incident;
        AskedRead { target: &self.job.target, uses: self.uses, is_poll, has_check: self.has_load_check }
    }

    /// From when on the loads that it shares let it start.
    pub(super) fn load_allows_at(&self, pressure: &Pressure) -> Duration {
        let read = self.asked();
        if read.is_poll { pressure.next_poll(read) } else { pressure.rests_until(read) }
    }
}
