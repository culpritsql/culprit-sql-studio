//! A server that is too busy refuses a read before its real work. That is no failure of the read, so it stays due and
//! waits only for the load that was too high: of its database, of its pool or of the server.
//!
//! While a load is too high, one poll a minute asks whether that is over. Everything else that shares the load rests
//! longer after each refusal. Only a read whose source measured the same load and let it go on ends the rest.
//!
//! An activity poll measures nothing, so it proves nothing about a load, and it goes on every minute. Only when the
//! server refuses an activity poll itself, because its pool is full, the others wait for the next try as well.
use super::deadlines::OWED_AFTER;
use super::{
    BTreeMap, Delay, Duration, LastReads, MAX_FAILURE_DELAY, MIN_RESOURCE_GAP_SECONDS, Moment, OutcomeKind,
    RESOURCE_GAP, ResourceAdmission, Result, ScheduleClass, ScheduledCollection, ScheduledJob, Scheduler,
    failure_delay,
};
use crate::fleet::admission_state::{Load, RestState};
use culprit_model::MeasurementScope;

/// A refusal so long after the end of a rest is about something new. Where no read measures the load, only the time can
/// show that.
const FORGOTTEN_AFTER: Duration = MAX_FAILURE_DELAY;

/// What the source's own check of its load said about a read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadCheck {
    /// Whose load was too high. None if the source refused the read and didn't say.
    pub refused_by: Option<MeasurementScope>,
    /// Every load that the source measured before it let the read go on.
    pub passed: Vec<MeasurementScope>,
}

impl LoadCheck {
    pub(super) fn is_measured(&self) -> bool {
        self.refused_by.is_some() || !self.passed.is_empty()
    }
}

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
}

/// The loads that were too high when a read of this pool last measured them.
#[derive(Clone, Default)]
pub(super) struct Pressure {
    rests: BTreeMap<Load, Rest>,
    /// Since when a load concerns the whole pool. Not saved, like the times of the last reads.
    since: Option<Duration>,
}

impl Pressure {
    fn latest(&self, target: &str, end: impl Fn(&Rest) -> Duration) -> Duration {
        let rests = self.rests.iter().filter(|(load, _)| load.concerns(target));
        rests.map(|(_, rest)| end(rest)).max().unwrap_or_default()
    }

    /// From when on a question about this target may be asked, or any read of it that isn't a poll.
    pub fn rests_until(&self, target: &str) -> Duration {
        self.latest(target, |rest| rest.until)
    }

    /// Whether a load of this target was too high, and no read has measured since that it is low enough.
    pub fn is_high(&self, target: &str) -> bool {
        self.rests.keys().any(|load| load.concerns(target))
    }

    /// When the next poll of this target may start.
    pub(super) fn next_poll(&self, target: &str, has_check: bool) -> Duration {
        self.latest(target, |rest| if has_check || rest.holds_all { rest.next_try } else { Duration::ZERO })
    }

    fn refused(&mut self, by: Option<MeasurementScope>, target: &str, has_check: bool, now: Duration) {
        let own = Load::Database(target.to_owned());
        let load = match by {
            Some(MeasurementScope::Database) => own,
            Some(MeasurementScope::Pool) => Load::Pool,
            Some(MeasurementScope::Server) => Load::Server,
            _ if self.rests.contains_key(&own) => own,
            _ => Load::Unmeasured(target.to_owned()),
        };
        // Without a number it can be the same load each time, whichever database was refused.
        let is_unmeasured = |load: &Load| matches!(load, Load::Unmeasured(_));
        let before = self.rests.iter().filter(|(known, _)| is_unmeasured(known) && is_unmeasured(&load));
        let before = before.map(|(_, rest)| rest.refusals).max().unwrap_or_default();
        let first = Rest { refusals: 0, holds_all: false, next_try: now, until: now, remembered: now };
        let rest = self.rests.entry(load).or_insert(first);
        rest.holds_all |= !has_check;
        rest.refusals = rest.refusals.max(before).saturating_add(1);
        rest.renew(now);
        self.since = self.since.or(self.concerns_all().then_some(now));
        self.tried(target, now);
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
        self.rests.keys().any(|load| !matches!(load, Load::Database(_)))
    }

    /// A read has ended that could have shown that a load is lower. It didn't, so the next poll asks in a minute.
    fn tried(&mut self, target: &str, now: Duration) {
        for (_, rest) in self.rests.iter_mut().filter(|(load, _)| load.concerns(target)) {
            rest.next_try = now.saturating_add(RESOURCE_GAP);
        }
    }

    /// Such a read wasn't a poll, so the others behind it rest as long as after the last refusal.
    fn renewed(&mut self, target: &str, now: Duration) {
        for (_, rest) in self.rests.iter_mut().filter(|(load, _)| load.concerns(target)) {
            rest.renew(now);
        }
    }

    /// A read is complete that asked for no load. So the server still takes reads, however high its load is.
    fn answered(&mut self, target: &str) {
        for (_, rest) in self.rests.iter_mut().filter(|(load, _)| load.concerns(target)) {
            rest.holds_all = false;
        }
    }

    /// Ends the rests that these measurements were about. The result says since when the whole pool had rested, if it
    /// may go on now.
    fn passed(&mut self, measured: &[MeasurementScope], target: &str) -> Option<Duration> {
        let left = |load: Load| match load {
            Load::Database(own) if own == target => {
                (!measured.contains(&MeasurementScope::Database)).then_some(Load::Database(own))
            }
            Load::Pool => (!measured.contains(&MeasurementScope::Pool)).then_some(load),
            Load::Server => (!measured.contains(&MeasurementScope::Server)).then_some(load),
            // If another database can be read, the refusals concern only the one that got them.
            Load::Unmeasured(own) => (own != target).then_some(Load::Database(own)),
            Load::Database(_) => Some(load),
        };
        let rests = std::mem::take(&mut self.rests);
        self.rests = rests.into_iter().filter_map(|(load, rest)| Some((left(load)?, rest))).collect();
        self.ended()
    }

    pub fn state(&self, now: Duration) -> Result<Vec<RestState>> {
        let state = |(load, rest): (&Load, &Rest)| -> Result<RestState> {
            Ok(RestState {
                load: load.clone(),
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
            Ok((saved.load.clone(), Rest { refusals, holds_all, next_try, until, remembered }))
        };
        let mut pressure = Self { rests: saved.iter().map(rest).collect::<Result<_>>()?, since: None };
        pressure.since = pressure.concerns_all().then_some(now);
        Ok(pressure)
    }

    #[cfg(test)]
    pub fn refusals(&self) -> Vec<(&Load, u32)> {
        self.rests.iter().map(|(load, rest)| (load, rest.refusals)).collect()
    }
}

/// The read that tells something about the loads of its pool.
#[derive(Clone, Copy)]
pub(super) struct AskedRead<'a> {
    pub target: &'a str,
    pub is_poll: bool,
    /// Whether its source looks at the load before it.
    pub has_check: bool,
}

impl ResourceAdmission {
    pub(super) fn learn(&mut self, kind: OutcomeKind, load: &LoadCheck, read: AskedRead<'_>, now: Duration) {
        let AskedRead { target, is_poll, has_check } = read;
        let forgotten = self.pressure.forget(now);
        match kind {
            OutcomeKind::Pressure => self.pressure.refused(load.refused_by, target, has_check, now),
            _ if !load.passed.is_empty() => {
                if let Some(since) = self.pressure.passed(&load.passed, target).or(forgotten) {
                    self.last_reads.rested(since, now);
                }
            }
            OutcomeKind::Complete => self.pressure.answered(target),
            OutcomeKind::LocalFailure | OutcomeKind::NotReady | OutcomeKind::Stopped if has_check => {
                self.pressure.tried(target, now);
                if !is_poll {
                    self.pressure.renewed(target, now);
                }
            }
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

    /// From when on the loads that it shares let it start.
    pub(super) fn load_allows_at(&self, pressure: &Pressure) -> Duration {
        match ScheduleClass::for_schedule(&self.job.schedule) {
            ScheduleClass::Incident => pressure.next_poll(&self.job.target, self.has_load_check),
            ScheduleClass::Background => pressure.rests_until(&self.job.target),
        }
    }
}
