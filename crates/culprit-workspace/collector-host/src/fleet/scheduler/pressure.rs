//! A server that is too busy refuses a read before its real work. That is no failure of the read, so it stays due and
//! waits only for the load that was too high: one resource of its database, of its pool or of the server.
//!
//! While a load is too high, one poll a minute asks whether that is over. Every other read that adds to it rests longer
//! after each refusal. Only a read whose source measured the same load and found it low enough ends the rest.
//!
//! A read that adds nothing to the resource goes on, so the question about a shortage is asked while it lasts. If nobody
//! knows which resource it was, every read waits.
//!
//! A rest is no measurement: a question whose own source doesn't look at the load goes out after a busy processor or an
//! unknown load only when a read that looks has found room, because every read adds to the first and nobody knows what it
//! adds to the second. So while one waits for that, a read that looks goes out every minute, also if it isn't due.
//!
//! Only the answers of the source say who looks, never the declaration of a read: the same question can look at the load
//! of a hosted database and at nothing on a server of its own.
//!
//! No scheduled read waits for a busy server without an end. One that a load puts off goes out when it is
//! [`PERIODS_PUT_OFF`] of its own periods late, whatever the load is then. That is so whichever read was refused,
//! because the polls keep a rest going and the others never get a try. It is also so if nobody was refused since the
//! read was due: where no poll asks for the load, all reads rest up to 15 minutes after the last refusal. The read
//! keeps its limits. So a server that is always busy still gets a read of every five minutes about every twenty
//! minutes, and no incident stays unseen. A restart doesn't begin that anew, but only a refusal after it shows that the
//! server is still busy. A question isn't sent that way, and a read that the server itself refuses rests like before.
//!
//! After an hour of load every read is late, and all of them at once would be the worst thing for such a server. So only
//! one of a pool goes past a load: the one that is late by the most of its own periods. The next one waits until that one
//! has ended and the pool has rested for it like for any read: fifty times its processor time, but at least 2 and at most
//! 60 seconds. Then it asks for the load itself before it reads. So what all of them cost together doesn't grow with the
//! number of databases. If the server refuses even the one that goes past its load, the next one follows in a minute.
//!
//! The rest often ends at the moment when a poll is due that wants to go past the load as well, and a poll goes before
//! any read that can start. So the read whose turn it is keeps it for a whole round of the polls, and until then a poll that
//! only waits for such a turn counts as one that isn't due. A read that finds no place in its round goes back in line.
//!
//! An activity poll measures nothing, so it proves nothing about a load, and it goes on every minute. Only when the
//! server refuses an activity poll itself, because its pool is full, the others wait for the next try as well.
use super::deadlines::OWED_AFTER;
use super::{
    BTreeMap, Delay, Duration, FocusStatus, FocusedJob, LastReads, MAX_FAILURE_DELAY, MIN_RESOURCE_GAP_SECONDS, Moment,
    OutcomeKind, RESOURCE_GAP, ResourceAdmission, Result, ScheduleClass, ScheduledCollection, ScheduledJob, Scheduler,
    catalog, failure_delay,
};
use crate::fleet::admission_state::{Load, RestState};
use culprit_model::{LimitedResource, MeasuredLoad, MeasurementScope, error::PressureReading};
use culprit_protocol::recipes::{ReadUse, WhenBusy};

mod recent;
use recent::RecentShortages;

/// A refusal so long after the end of a rest is about something new. Where no read measures the load, only the time can
/// show that.
const FORGOTTEN_AFTER: Duration = MAX_FAILURE_DELAY;
/// So many of its periods a read waits at most for a server that is too busy. Chosen, not measured.
const PERIODS_PUT_OFF: u32 = 3;
/// Nobody knows when a read will find room, and no collector runs for so long.
const UNTIL_MEASURED: Duration = Duration::from_secs(1 << 40);

/// The read that goes past the load of its pool next, and from when on another one may do so instead.
#[derive(Clone, Copy)]
pub(super) struct Turn<'a> {
    first: &'a str,
    others_from: Duration,
}

/// By the name of the pool.
pub(super) type TurnsPastLoad<'a> = BTreeMap<&'a str, Turn<'a>>;

/// What the source's own check of its load said about a read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LoadCheck {
    /// What was too high. None if the source refused the read and didn't say.
    pub refused_by: Option<RefusedBy>,
    /// The same in full, for whoever asks why a question waits.
    pub reading: Option<PressureReading>,
    /// Every load that the source measured before it let the read go on, and that was low enough.
    pub passed: Vec<MeasuredLoad>,
    /// Real shortages reported alongside the verdict, including those this read could pass.
    pub high: Vec<PressureReading>,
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

/// Whose load the source of a read has looked at in this run, by its own answers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Looks {
    database: bool,
    pool: bool,
    server: bool,
}

impl Looks {
    pub const EVERYWHERE: Self = Self { database: true, pool: true, server: true };

    pub fn learn(&mut self, check: &LoadCheck) {
        let refused = check.refused_by.iter().map(|by| by.scope);
        for scope in check.passed.iter().map(|load| load.scope).chain(refused) {
            match scope {
                MeasurementScope::Database => self.database = true,
                MeasurementScope::Pool => self.pool = true,
                MeasurementScope::Server => self.server = true,
                _ => {}
            }
        }
    }

    /// Whether a read that looks there can find room after this.
    fn at(self, (load, resource): &Cause) -> bool {
        match load {
            Load::Pool => self.pool,
            Load::Server => self.server,
            Load::Database(_) if resource.is_some() => self.database,
            // Whatever load a read of this database measures, nobody has to guess any more why another was refused.
            Load::Database(_) | Load::Unmeasured(_) => self.database || self.pool || self.server,
        }
    }
}

/// The next question of this kind about the same database goes through the same source, so it looks at the same loads.
pub(super) fn whose_question(job: &FocusedJob) -> (String, String) {
    (job.target.clone(), job.recipe_id.clone())
}

/// Why reads rest: a load, and the resource of it that was too high, if that is known.
type Cause = (Load, Option<LimitedResource>);

fn cause(target: &str, scope: MeasurementScope, resource: Option<LimitedResource>) -> Option<Cause> {
    let owner = match scope {
        MeasurementScope::Database => Load::Database(target.to_owned()),
        MeasurementScope::Pool => Load::Pool,
        MeasurementScope::Server => Load::Server,
        _ => return None,
    };
    Some((owner, resource))
}

#[derive(Clone)]
struct Rest {
    refusals: u32,
    /// When the last read was refused for it in this run of the collector.
    refused_at: Duration,
    /// Whether the check of a read found this. Otherwise the server refused a read itself, and only the time can show
    /// when that is over.
    by_check: bool,
    /// What that check found last. Not saved.
    reading: Option<PressureReading>,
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
        self.refused_at = self.refused_at.max(other.refused_at);
        self.by_check |= other.by_check;
        self.reading = self.reading.take().or_else(|| other.reading.clone());
        self.holds_all |= other.holds_all;
        self.next_try = self.next_try.max(other.next_try);
        self.until = self.until.max(other.until);
        self.remembered = self.remembered.max(other.remembered);
    }

    /// Whether only a measurement can end this for a read that doesn't look itself.
    fn needs_measurement(&self, (_, resource): &Cause) -> bool {
        self.by_check && matches!(resource, None | Some(LimitedResource::Cpu))
    }
}

/// The loads that were too high when a read of this pool last measured them.
#[derive(Clone, Default)]
pub(super) struct Pressure {
    rests: BTreeMap<Cause, Rest>,
    recent: RecentShortages,
    /// Since when a load concerns the whole pool. Not saved, like the times of the last reads.
    since: Option<Duration>,
    /// When the next read may go out although a load is too high, as far as the last one that did so is concerned. Not
    /// saved, because after a restart none goes before another one was refused.
    next_past: Duration,
}

impl Pressure {
    fn latest(&self, read: AskedRead<'_>, end: impl Fn(&Rest) -> Duration) -> Duration {
        let rests = self.rests.iter().filter(|(cause, _)| read.waits_for(cause));
        rests.map(|(_, rest)| end(rest)).max().unwrap_or_default()
    }

    /// From when on this may be asked, if it is a question or any read that isn't a poll.
    pub fn rests_until(&self, read: AskedRead<'_>) -> Duration {
        let is_unmeasured = self.unmeasured(read).next().is_some();
        if is_unmeasured { UNTIL_MEASURED } else { self.latest(read, |rest| rest.until).max(self.recent.until(read)) }
    }

    /// When a read was last refused for a load that this one waits for too.
    fn refused_at(&self, read: AskedRead<'_>) -> Duration {
        self.latest(read, |rest| rest.refused_at)
    }

    /// Until when this read rests because one was refused in this run, itself or another one. In all that time nobody has
    /// to be refused again. A poll doesn't rest, it goes on asking.
    fn rests_after_refusal_until(&self, read: AskedRead<'_>) -> Duration {
        let makes_it_rest = |rest: &Rest| !read.is_poll && !rest.refused_at.is_zero();
        self.latest(read, |rest| if makes_it_rest(rest) { rest.until } else { Duration::ZERO })
    }

    /// The server itself refused reads like this one, so it would only refuse the next one too.
    fn refused_by_server(&self, read: AskedRead<'_>) -> Duration {
        self.latest(read, |rest| if rest.by_check { Duration::ZERO } else { rest.until })
    }

    /// Whether a check found that a load is too high which this read waits for. A refusal of the server itself is no load.
    fn is_measured_high(&self, read: AskedRead<'_>) -> bool {
        self.rests.iter().any(|(cause, rest)| rest.by_check && read.waits_for(cause))
    }

    /// The rests that this read can't end itself, so that it waits until another one has found room.
    fn unmeasured<'a>(&'a self, read: AskedRead<'a>) -> impl Iterator<Item = (&'a Cause, &'a Rest)> {
        let waits = move |(cause, rest): &(&Cause, &Rest)| {
            rest.needs_measurement(cause) && read.waits_for(cause) && !read.looks.at(cause)
        };
        self.rests.iter().filter(waits)
    }

    /// What this read waits for until another one has found room, as a source said it last. After a restart nobody knows
    /// that before the next read that looks, a minute later at most.
    fn awaited(&self, read: AskedRead<'_>) -> Option<PressureReading> {
        self.unmeasured(read).find_map(|(_, rest)| rest.reading.clone())
    }

    /// Whether a load that this read adds to was too high, and no read has measured since that it is low enough.
    pub fn is_high(&self, read: AskedRead<'_>) -> bool {
        self.rests.keys().any(|cause| read.waits_for(cause))
    }

    /// When this poll may start.
    pub(super) fn next_poll(&self, read: AskedRead<'_>) -> Duration {
        self.latest(read, |rest| if read.has_check || rest.holds_all { rest.next_try } else { Duration::ZERO })
            .max(self.recent.until(read))
    }

    fn refused(&mut self, check: &LoadCheck, read: AskedRead<'_>, now: Duration) {
        let reported = check.refused_by.and_then(|by| cause(read.target, by.scope, by.resource));
        let mut cause = reported.unwrap_or_else(|| {
            let own = Load::Database(read.target.to_owned());
            if self.rests.keys().any(|(load, _)| *load == own) {
                (own, None)
            } else {
                (Load::Unmeasured(read.target.to_owned()), None)
            }
        });
        // A read that is refused for what it doesn't rest for would be refused again at once. So its cause counts as
        // unknown.
        if !read.waits_for(&cause) {
            cause.1 = None;
        }
        let before = self.refusals_before(&cause, read.target, now);
        if cause.1.is_some() {
            self.is_known_now(read, |load| *load == cause.0);
        }
        let first = Rest {
            refusals: 0,
            refused_at: now,
            by_check: false,
            reading: None,
            holds_all: false,
            next_try: now,
            until: now,
            remembered: now,
        };
        let rest = self.rests.entry(cause).or_insert(first);
        rest.by_check |= check.refused_by.is_some();
        rest.reading.clone_from(&check.reading);
        rest.holds_all |= !read.has_check;
        rest.refusals = before.saturating_add(1);
        rest.refused_at = now;
        rest.renew(now);
        self.since = self.since.or(self.concerns_all(now).then_some(now));
        self.tried(read, now);
    }

    /// How often reads were refused for what can be the same as this. Without a number it can be any resource, and the
    /// same load each time, whichever database was refused.
    fn refusals_before(&self, (load, resource): &Cause, target: &str, now: Duration) -> u32 {
        let is_new_unmeasured = matches!(load, Load::Unmeasured(_));
        let may_be_same = |(known, of): &Cause| match known {
            Load::Unmeasured(own) => is_new_unmeasured || own == target,
            known => known == load && (of == resource || of.is_none() || resource.is_none()),
        };
        let before = self.rests.iter().filter(|(cause, rest)| may_be_same(cause) && rest.is_remembered(now));
        before.map(|(_, rest)| rest.refusals).max().unwrap_or_default()
    }

    /// The result says since when the whole pool had rested, if nothing remembered makes it rest any more.
    fn forget(&mut self, now: Duration) -> Option<Duration> {
        self.rests.retain(|cause, rest| rest.is_remembered(now) || rest.needs_measurement(cause));
        self.ended(now)
    }

    fn ended(&mut self, now: Duration) -> Option<Duration> {
        if self.concerns_all(now) { None } else { self.since.take() }
    }

    /// Whether every read of the pool rests. One that is forgotten holds only who can't look himself, so it excuses
    /// nothing that the others wait after it.
    fn concerns_all(&self, now: Duration) -> bool {
        self.rests.iter().any(|((load, _), rest)| !matches!(load, Load::Database(_)) && rest.is_remembered(now))
    }

    fn held(&mut self, read: AskedRead<'_>) -> impl Iterator<Item = &mut Rest> {
        self.rests.iter_mut().filter(move |(cause, _)| read.waits_for(cause)).map(|(_, rest)| rest)
    }

    /// A read has ended that could have shown that a load is lower. It didn't, so the next poll asks in a minute.
    pub(super) fn tried(&mut self, read: AskedRead<'_>, now: Duration) {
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

    /// A read has ended that went out although a load was too high, or it was refused even so. The pool rests until then.
    pub(super) fn went_past(&mut self, rested: Duration) {
        self.next_past = rested;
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
    fn passed(&mut self, measured: &[MeasuredLoad], read: AskedRead<'_>, now: Duration) -> Option<Duration> {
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
        self.ended(now)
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
                by_check: rest.by_check,
                holds_all: rest.holds_all,
                next_try_ms: Delay::remaining_ms(rest.next_try, now)?,
                until_ms: Delay::remaining_ms(rest.until, now)?,
                remembered_ms: Delay::remaining_ms(rest.remembered, now)?,
            })
        };
        let goes_on = |(cause, rest): &(&Cause, &Rest)| rest.is_remembered(now) || rest.needs_measurement(cause);
        self.rests.iter().filter(goes_on).map(state).collect()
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
            let RestState { refusals, by_check, holds_all, .. } = *saved;
            let refused_at = Duration::ZERO;
            let rest = Rest { refusals, refused_at, by_check, reading: None, holds_all, next_try, until, remembered };
            Ok(((saved.load.clone(), saved.resource), rest))
        };
        let mut pressure = Self { rests: saved.iter().map(rest).collect::<Result<_>>()?, ..Self::default() };
        pressure.since = pressure.concerns_all(now).then_some(now);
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
    /// Whether its source looks at the load before it. A question counts as one that does, because it isn't sent as often
    /// as a poll, so its refusal says nothing about the polls.
    pub has_check: bool,
    /// Whose load that is, as far as it's known. Only such a read may be the first one after a rest that needs a
    /// measurement.
    pub looks: Looks,
}

impl AskedRead<'_> {
    /// Whether it shares this load and rests for what was too high. If nobody knows what that was, every read rests.
    fn waits_for(&self, (load, resource): &Cause) -> bool {
        load.concerns(self.target) && resource.is_none_or(|resource| self.uses.waits_for(resource))
    }
}

impl ResourceAdmission {
    pub(super) fn learn(&mut self, kind: OutcomeKind, load: &LoadCheck, read: AskedRead<'_>, now: Duration) {
        self.pressure.recent.observe(kind, load, read.target, now);
        let forgotten = self.pressure.forget(now);
        match kind {
            OutcomeKind::Pressure => self.pressure.refused(load, read, now),
            _ if !load.passed.is_empty() => {
                if let Some(since) = self.pressure.passed(&load.passed, read, now).or(forgotten) {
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

    pub(super) fn asked<'a>(&self, job: &'a FocusedJob) -> AskedRead<'a> {
        let uses = self.question_uses.get(&job.recipe_id).copied().unwrap_or(ReadUse::EVERYTHING);
        let looks = self.question_looks.get(&whose_question(job)).copied().unwrap_or_default();
        AskedRead { target: &job.target, uses, is_poll: false, has_check: true, looks }
    }

    /// The load that keeps a question back until a read has found room, for whoever asks why nobody asks it.
    pub fn awaited_load(&self, key: &str) -> Option<PressureReading> {
        let question = self.focused.get(key).filter(|question| question.status == FocusStatus::Pending)?;
        self.resources.get(&question.job.resource)?.pressure.awaited(self.asked(&question.job))
    }

    /// While anything waits until another read has found room, one that looks at that load goes out every minute, also if
    /// it isn't due. Each of them can go at any time, because a new collector starts with all of them.
    pub(super) fn keep_measuring(&mut self, now: Duration) -> Result<()> {
        let mut awaited = BTreeMap::new();
        let mut note = |pool: &str, read: AskedRead<'_>| {
            let Some(admission) = self.resources.get(pool) else { return };
            let rests = admission.pressure.unmeasured(read);
            awaited.extend(rests.map(|(cause, rest)| ((pool.to_owned(), cause.clone()), rest.next_try.max(now))));
        };
        let questions = self.focused.values().filter(|question| question.status == FocusStatus::Pending);
        for question in questions.filter(|question| !self.holds(&question.job.resource, &question.job.target)) {
            note(&question.job.resource, self.asked(&question.job));
        }
        for job in self.jobs.iter().filter(|job| job.due <= now && !job.asked().is_poll && !self.is_held(&job.job)) {
            note(&job.job.resource, job.asked());
        }
        for ((pool, cause), at) in awaited {
            let looks = |job: &&ScheduledJob<N>| {
                let is_there = job.job.resource == pool && !self.is_held(&job.job) && cause.0.concerns(&job.job.target);
                is_there && job.has_load_check && (job.looks == Looks::default() || job.looks.at(&cause))
            };
            if self.jobs.iter().filter(looks).any(|job| self.held_until(job) <= at) {
                continue;
            }
            // One that failed last time shows less, and the one that was refused last surely looks at this load.
            let by_worth = |job: &&ScheduledJob<N>| (job.failures, std::cmp::Reverse(job.refused_at), job.due);
            let best = self.jobs.iter().filter(looks).min_by_key(by_worth);
            let Some(key) = best.map(|job| job.job.key.clone()) else { continue };
            let index = self.static_index(&key)?;
            let job = &mut self.jobs[index];
            job.measures = true;
            job.due = job.due.min(at);
            job.protected_deadline = catalog::deadline(&job.job.schedule, job.due)?;
            self.families.entry(job.job.family.clone()).and_modify(|due| *due = (*due).min(at));
        }
        Ok(())
    }

    pub(super) fn load_allows_at(&self, pending: &ScheduledJob<N>) -> Duration {
        let pool = self.resources.get(&pending.job.resource);
        pool.map_or(Duration::ZERO, |pool| pending.load_allows_at(&pool.pressure))
    }

    /// Whose turn it is in each pool: of the reads that may go past its load when the turn begins, the one that is late by
    /// the most of its own periods. One that can't start within the round leaves the turn to the others.
    pub(super) fn turns_past_load(&self) -> TurnsPastLoad<'_> {
        let waiting = self.jobs.iter().filter(|read| !self.is_held(&read.job)).filter_map(|read| {
            let pool = self.resources.get(&read.job.resource)?;
            Some((read, read.goes_anyway_at(&pool.pressure)?))
        });
        let waiting = waiting.collect::<Vec<_>>();
        let mut begins = BTreeMap::<&str, Duration>::new();
        for (read, at) in &waiting {
            begins.entry(&read.job.resource).and_modify(|first| *first = (*at).min(*first)).or_insert(*at);
        }
        let round = Duration::from_secs(u64::from(self.poll_round().unwrap_or_default()));
        let mut turns = BTreeMap::<&str, (&ScheduledJob<N>, Turn<'_>)>::new();
        for (read, at) in waiting {
            let begin = begins[read.job.resource.as_str()];
            let others_from = begin.saturating_add(round);
            let schedule = &read.job.schedule;
            if at > begin
                || self.periodic_ready_at(read) > others_from
                || !(ScheduleClass::short_batch(schedule) || self.leaves_gap(&schedule.budget))
            {
                continue;
            }
            let turn = Turn { first: &read.job.key, others_from };
            let (first, kept) = turns.entry(&read.job.resource).or_insert((read, turn));
            if read.put_off_for(begin) > first.put_off_for(begin) {
                (*first, *kept) = (read, turn);
            }
        }
        turns.into_iter().map(|(pool, (_, turn))| (pool, turn)).collect()
    }

    /// The read of this pool whose turn it was, if another one goes past the load now.
    pub(super) fn passed_over(
        &self,
        now: Duration,
        started: &ScheduledJob<N>,
        turns: &TurnsPastLoad<'_>,
    ) -> Option<usize> {
        let turn = turns.get(started.job.resource.as_str()).filter(|turn| turn.first != started.job.key)?;
        let is_over = self.when_busy_at(started, now, turns) == WhenBusy::GoesAnyway;
        self.jobs.iter().position(|read| is_over && read.job.key == turn.first)
    }

    fn goes_past_load_at(&self, pending: &ScheduledJob<N>, turns: &TurnsPastLoad<'_>) -> Option<Duration> {
        let at = pending.goes_anyway_at(&self.resources.get(&pending.job.resource)?.pressure)?;
        let another = turns.get(pending.job.resource.as_str()).filter(|turn| turn.first != pending.job.key);
        Some(another.map_or(at, |turn| at.max(turn.others_from)))
    }

    /// When it can start as far as its own rests are concerned, and without taking the turn of another read.
    pub(super) fn ready_in_turn_at(&self, pending: &ScheduledJob<N>, turns: &TurnsPastLoad<'_>) -> Duration {
        self.periodic_ready_at(pending).max(self.leaves_turn_until(pending, turns))
    }

    /// Until when a read leaves another one its turn. It doesn't wait for that if it finds room before.
    fn leaves_turn_until(&self, pending: &ScheduledJob<N>, turns: &TurnsPastLoad<'_>) -> Duration {
        let Some(pool) = self.resources.get(&pending.job.resource) else { return Duration::ZERO };
        let past_load = self.goes_past_load_at(pending, turns);
        past_load.map_or(Duration::ZERO, |at| at.min(pending.finds_room_at(&pool.pressure)))
    }

    pub(super) fn when_busy_at(&self, pending: &ScheduledJob<N>, now: Duration, turns: &TurnsPastLoad<'_>) -> WhenBusy {
        let at = self.goes_past_load_at(pending, turns);
        if at.is_some_and(|at| at <= now) { WhenBusy::GoesAnyway } else { WhenBusy::WaitsForRoom }
    }
}

impl<N> ScheduledJob<N> {
    /// Before its first answer, every read but an activity poll is taken for one whose source checks its load.
    pub(super) fn may_have_load_check(collection: &ScheduledCollection<N>) -> bool {
        !matches!(collection, ScheduledCollection::Activity { .. })
    }

    pub(super) fn asked(&self) -> AskedRead<'_> {
        let is_poll = ScheduleClass::for_schedule(&self.job.schedule) == ScheduleClass::Incident;
        let looks = if self.has_load_check { Looks::EVERYWHERE } else { Looks::default() };
        AskedRead { target: &self.job.target, uses: self.uses, is_poll, has_check: self.has_load_check, looks }
    }

    /// From when on the loads that it shares let it start.
    pub(super) fn load_allows_at(&self, pressure: &Pressure) -> Duration {
        let with_room = self.finds_room_at(pressure);
        self.goes_anyway_at(pressure).map_or(with_room, |at| with_room.min(at))
    }

    fn finds_room_at(&self, pressure: &Pressure) -> Duration {
        let read = self.asked();
        if read.is_poll || self.measures { pressure.next_poll(read) } else { pressure.rests_until(read) }
    }

    /// From when on it goes out although the load is still too high. None if no load has put it off since it was due. Its
    /// periods begin when it was due, however long the others have rested by then, so a read that has only just become due
    /// waits for them as well. After a restart it was due when the collector came back. How late it was before that is
    /// saved, and counts once a read was refused again. The time without a collector doesn't count.
    pub(super) fn goes_anyway_at(&self, pressure: &Pressure) -> Option<Duration> {
        let read = self.asked();
        if !pressure.is_measured_high(read) {
            return None;
        }
        let late_by = if self.refused_at.max(pressure.refused_at(read)) > self.due {
            self.late_by
        } else if pressure.rests_after_refusal_until(read) > self.due || pressure.unmeasured(read).next().is_some() {
            // Nobody was refused since it was due, because all of them rest, or perhaps no read looks at that load any more.
            // So nobody knows whether the server is still busy, and how late the read was before doesn't count.
            Duration::ZERO
        } else {
            return None;
        };
        let period = Duration::from_secs(u64::from(self.job.schedule.every_seconds));
        let late = Moment::ago(late_by, self.due).plus(PERIODS_PUT_OFF * period);
        Some(late.max(pressure.refused_by_server(read)).max(pressure.next_past))
    }

    /// How many of its periods it has waited to go past a load. That goes on while others are refused. But if it was
    /// refused itself although it went past the load, or found no place in its turn, the others have theirs first.
    fn put_off_for(&self, now: Duration) -> f64 {
        let waited = match self.turned_away_at {
            Some(at) if at > self.due => now.saturating_sub(at),
            _ => Moment::ago(self.late_by, self.due).age(now),
        };
        waited.as_secs_f64() / f64::from(self.job.schedule.every_seconds)
    }
}
