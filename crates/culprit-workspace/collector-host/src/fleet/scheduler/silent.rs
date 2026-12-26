//! One attempt at a database that gives no answer holds the only place for up to 22 seconds, and one of its many reads
//! is nearly always due. So such a database rests as a whole, longer each time, and then one of its reads tries.
//!
//! The other databases of its pool go on until a second one is silent as well. Then it is probably their server, so the
//! whole pool rests. After that one database is asked first, and the pool goes on only when it answers.
use super::{
    BTreeMap, Duration, FocusedJob, Job, MIN_RESOURCE_GAP_SECONDS, OutcomeKind, RESOURCE_GAP, Route, ScheduleClass,
    failure_delay,
};
use std::collections::BTreeSet;

/// A long read also runs into its limit on a healthy database, so one answer that is missing shows nothing yet.
const SILENT_AFTER: u32 = 2;

#[derive(Default)]
struct Silence {
    /// How many reads in a row had no answer.
    unanswered: u32,
    rests_until: Duration,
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

    fn falls_silent(&mut self, connection: &str, now: Duration) {
        if !self.silent.iter().any(|silent| silent == connection) {
            self.silent.push(connection.to_owned());
        }
        if let Some(first) = self.silent.iter().find(|silent| *silent != connection) {
            let databases = [first.clone(), connection.to_owned()];
            let has_others = self.silent.len() < self.databases.len();
            let silence = PoolSilence { since: now, databases };
            let rest = self.rests.get_or_insert(PoolRest { silence, others_first_until: now });
            rest.others_first_until = if has_others { now.saturating_add(RESOURCE_GAP * 2) } else { now };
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
}

impl<'a> AskedDatabase<'a> {
    pub fn by_schedule<N>(job: &'a Job<N>) -> Self {
        let is_poll = ScheduleClass::for_schedule(&job.schedule) == ScheduleClass::Incident;
        Self { connection: &job.connection, pool: &job.resource, is_poll }
    }

    pub fn by_question(job: &'a FocusedJob) -> Self {
        Self { connection: &job.connection, pool: &job.resource, is_poll: false }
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
        let pool = self.pools.get(pool).filter(|pool| pool.silent.iter().any(|silent| silent == connection));
        let rest = pool.and_then(|pool| pool.rests.as_ref());
        rest.map_or(own, |rest| own.max(rest.others_first_until))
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

    pub fn learn(&mut self, kind: OutcomeKind, read: AskedDatabase<'_>, now: Duration) {
        let counts = self.counts(read);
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
                silence.unanswered = silence.unanswered.saturating_add(1);
                if silence.unanswered >= SILENT_AFTER {
                    let rests = silence.unanswered - SILENT_AFTER + 1;
                    silence.rests_until = now.saturating_add(failure_delay(MIN_RESOURCE_GAP_SECONDS, rests));
                }
                if matches!(kind, OutcomeKind::Unanswered) || pool.rests.is_some() {
                    pool.falls_silent(read.connection, now);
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
