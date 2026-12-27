//! One attempt at a database that gives no answer holds the only place for up to 22 seconds, and one of its many reads
//! is nearly always due. So such a database rests as a whole, longer each time, and then one of its reads tries.
//!
//! The other databases of its pool go on until a second one is silent as well. Then it is probably their server, so the
//! whole pool rests. After that one database is asked first, and the pool goes on only when it answers. As long as their
//! server doesn't accept a connection, the pool rests for one minute and then for two: a server that hangs in its sign-in
//! may keep every login that somebody has tried. A database rests no longer than that for the same reason.
//!
//! A poll may take a second for each of its statements. Sometimes the server needs longer once, for example to make a plan
//! or because its processors are busy. Nobody sees what goes on there until the next poll, so that one comes sooner.
//! Together these tries count as one poll without an answer. A server that accepts no connection gets no such try.
use super::{
    BTreeMap, Duration, FocusedJob, Job, MIN_RESOURCE_GAP_SECONDS, Outcome, OutcomeKind, RESOURCE_GAP, Route,
    ScheduleClass, ScheduledCollection, failure_delay, failure_delay_up_to,
};
use std::collections::BTreeSet;

/// A long read also runs into its limit on a healthy database, so one answer that is missing shows nothing yet.
const SILENT_AFTER: u32 = 2;
/// The longest rest while no login is accepted. Nothing of Culprit runs there, and the minutes after such a server is back
/// explain the most.
const LONGEST_WITHOUT_LOGIN: Duration = Duration::from_secs(120);
/// From the end of a poll that ran out of time to its next try. One that held the slot for longer than this itself gets no
/// other try, because all reads share that slot.
const BEFORE_A_SECOND_TRY: Duration = Duration::from_secs(10);
/// So many follow each other. If they have no answer either, the server needs more than a moment.
const MOST_SECOND_TRIES: u32 = 2;

fn rest_without_login(logins: u32) -> Duration {
    failure_delay_up_to(LONGEST_WITHOUT_LOGIN, MIN_RESOURCE_GAP_SECONDS, logins)
}

#[derive(Default)]
struct Silence {
    /// How many reads in a row had no answer after their login.
    unanswered: u32,
    /// How many logins in a row weren't accepted since then.
    unaccepted: u32,
    /// How many polls came sooner since the last answer, because the one before ran out of time.
    second_tries: u32,
    rests_until: Duration,
}

impl Silence {
    fn goes_on(&mut self, had_login: bool, now: Duration) {
        if had_login {
            (self.unanswered, self.unaccepted) = (self.unanswered.saturating_add(1), 0);
        } else {
            self.unaccepted = self.unaccepted.saturating_add(1);
        }
        let Some(before) = self.unanswered.saturating_add(self.unaccepted).checked_sub(SILENT_AFTER) else { return };
        let rest = if had_login {
            failure_delay(MIN_RESOURCE_GAP_SECONDS, before.saturating_add(1))
        } else {
            rest_without_login(before.saturating_add(1))
        };
        self.rests_until = now.saturating_add(rest);
    }
}

/// Why a whole pool rests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolSilence {
    pub since: Duration,
    /// The connections of the two databases that gave no answer, the first one first.
    pub databases: [String; 2],
}

struct PoolRest {
    silence: PoolSilence,
    /// How many logins in a row the server didn't accept.
    unaccepted: u32,
    until: Duration,
    /// Until then only a database may be asked that isn't silent itself, if the pool has one.
    others_first_until: Duration,
}

#[derive(Default)]
struct Pool {
    /// By connection. The whole pool can be a target of its own, which is read through one of its databases.
    databases: BTreeSet<String>,
    /// Those that gave no answer since they last did, in the order in which that began.
    silent: Vec<String>,
    rests: Option<PoolRest>,
}

impl Pool {
    fn another_is_silent(&self, connection: &str) -> bool {
        self.silent.iter().any(|silent| silent != connection)
    }

    fn falls_silent(&mut self, connection: &str, had_login: bool, now: Duration) {
        if !self.silent.iter().any(|silent| silent == connection) {
            self.silent.push(connection.to_owned());
        }
        if let Some(first) = self.silent.iter().find(|silent| *silent != connection) {
            let databases = [first.clone(), connection.to_owned()];
            let has_others = self.silent.len() < self.databases.len();
            let silence = PoolSilence { since: now, databases };
            let begun = PoolRest { silence, unaccepted: 0, until: now, others_first_until: now };
            let rest = self.rests.get_or_insert(begun);
            rest.unaccepted = if had_login { 0 } else { rest.unaccepted.saturating_add(1) };
            let rests = if had_login { RESOURCE_GAP } else { rest_without_login(rest.unaccepted) };
            rest.until = now.saturating_add(rests);
            rest.others_first_until = if has_others { rest.until.saturating_add(RESOURCE_GAP) } else { now };
        }
    }
}

/// Only for this run. After a restart, two reads find it out again.
pub(super) struct SilentDatabases {
    databases: BTreeMap<String, Silence>,
    pools: BTreeMap<String, Pool>,
}

/// The read that had an answer or none.
#[derive(Clone, Copy)]
pub(super) struct AskedDatabase<'a> {
    connection: &'a str,
    pool: &'a str,
    is_poll: bool,
    had_login: bool,
    /// A look at the activity whose time was over, and that held the slot for a moment only.
    may_be_tried_soon: bool,
}

impl<'a> AskedDatabase<'a> {
    pub fn by_schedule<N>(job: &'a Job<N>, outcome: &Outcome, elapsed: Duration) -> Self {
        let is_poll = ScheduleClass::for_schedule(&job.schedule) == ScheduleClass::Incident;
        let may_be_tried_soon = is_poll
            && matches!(outcome, Outcome::OutOfTime)
            && matches!(job.schedule.collection, ScheduledCollection::Activity { .. })
            && elapsed <= BEFORE_A_SECOND_TRY;
        let had_login = outcome.had_login();
        Self { connection: &job.connection, pool: &job.resource, is_poll, had_login, may_be_tried_soon }
    }

    pub fn by_question(job: &'a FocusedJob, outcome: &Outcome) -> Self {
        let had_login = outcome.had_login();
        Self { connection: &job.connection, pool: &job.resource, is_poll: false, had_login, may_be_tried_soon: false }
    }
}

impl SilentDatabases {
    pub fn of<'a>(routes: impl Iterator<Item = &'a Route>) -> Self {
        let mut pools = BTreeMap::<String, Pool>::new();
        for route in routes {
            pools.entry(route.resource.clone()).or_default().databases.insert(route.connection.clone());
        }
        Self { databases: BTreeMap::new(), pools }
    }

    /// From when on this database may be asked.
    pub fn rests_until(&self, pool: &str, connection: &str) -> Duration {
        let own = self.databases.get(connection).map_or(Duration::ZERO, |silence| silence.rests_until);
        let Some(pool) = self.pools.get(pool) else { return own };
        let Some(rest) = &pool.rests else { return own };
        let is_silent = pool.silent.iter().any(|silent| silent == connection);
        own.max(if is_silent { rest.until.max(rest.others_first_until) } else { rest.until })
    }

    pub fn resting_pools(&self) -> impl Iterator<Item = (&str, &PoolSilence)> {
        self.pools.iter().filter_map(|(pool, state)| Some((pool.as_str(), &state.rests.as_ref()?.silence)))
    }

    fn rests(&self, pool: &str) -> bool {
        self.pools.get(pool).is_some_and(|pool| pool.rests.is_some())
    }

    /// Whether this missing answer counts. While polls are answered, a slow read is only a slow read. In a pool that rests
    /// nobody has answered yet.
    fn counts(&self, read: AskedDatabase<'_>) -> bool {
        read.is_poll || self.databases.contains_key(read.connection) || self.rests(read.pool)
    }

    /// What the outcome of this read means for its pool.
    pub fn for_pool(&self, kind: OutcomeKind, read: AskedDatabase<'_>) -> OutcomeKind {
        let Some(pool) = self.pools.get(read.pool) else { return kind };
        match kind {
            OutcomeKind::DatabaseUnavailable if pool.rests.is_none() => OutcomeKind::LocalFailure,
            OutcomeKind::Unanswered if !self.counts(read) || pool.databases.len() == 1 => OutcomeKind::Stopped,
            OutcomeKind::Unanswered if !pool.another_is_silent(read.connection) => OutcomeKind::LocalFailure,
            // Also its polls wait, whichever read it was.
            OutcomeKind::Unanswered | OutcomeKind::DatabaseUnavailable => OutcomeKind::Unanswered,
            kind => kind,
        }
    }

    /// The wait before the next try, if this poll gets one. If more than one database of its pool gives no answer, it's
    /// probably their server, so the pool rests instead.
    pub fn second_try(&self, read: AskedDatabase<'_>) -> Option<Duration> {
        let tries = self.databases.get(read.connection).map_or(0, |silence| silence.second_tries);
        let is_the_server = matches!(self.for_pool(OutcomeKind::Unanswered, read), OutcomeKind::Unanswered);
        let gets_one = read.may_be_tried_soon && tries < MOST_SECOND_TRIES && !is_the_server;
        gets_one.then_some(BEFORE_A_SECOND_TRY)
    }

    /// A poll that gets a second try counts only once with all of its tries, but its pool knows of it at once.
    pub fn learn(&mut self, kind: OutcomeKind, read: AskedDatabase<'_>, now: Duration) {
        let (counts, gets_second_try) = (self.counts(read), self.second_try(read).is_some());
        let Some(pool) = self.pools.get_mut(read.pool) else { return };
        match kind {
            // Also a refusal is an answer. It ends the rest of the pool, but not the silence of its other databases.
            OutcomeKind::Complete | OutcomeKind::LocalFailure => {
                self.databases.remove(read.connection);
                pool.silent.retain(|silent| silent != read.connection);
                pool.rests = None;
            }
            OutcomeKind::Unanswered if !counts => {}
            OutcomeKind::Unanswered | OutcomeKind::DatabaseUnavailable => {
                let silence = self.databases.entry(read.connection.to_owned()).or_default();
                if gets_second_try {
                    (silence.second_tries, silence.unaccepted) = (silence.second_tries + 1, 0);
                } else {
                    silence.goes_on(read.had_login, now);
                }
                if matches!(kind, OutcomeKind::Unanswered) || pool.rests.is_some() {
                    pool.falls_silent(read.connection, read.had_login, now);
                }
            }
            // Nothing was asked, or this says nothing about whether the database answers.
            OutcomeKind::Withheld
            | OutcomeKind::NotReady
            | OutcomeKind::NotStarted
            | OutcomeKind::AdmissionExpired
            | OutcomeKind::NoRoom
            | OutcomeKind::Stopped
            | OutcomeKind::Failed
            | OutcomeKind::Pressure
            | OutcomeKind::Skipped { .. } => {}
        }
    }
}
