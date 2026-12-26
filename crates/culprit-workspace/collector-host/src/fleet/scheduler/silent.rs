//! One attempt at a database that gives no answer holds the only place for up to 22 seconds, and one of its many reads
//! is nearly always due. So such a database rests as a whole, longer each time, and then one of its reads tries.
//!
//! The other databases of its pool go on, unless one of them is silent as well: then it is their server.
use super::{
    BTreeMap, BTreeSet, Duration, FocusedJob, Job, MIN_RESOURCE_GAP_SECONDS, OutcomeKind, ScheduleClass, failure_delay,
};

/// A long read also runs into its limit on a healthy database, so one answer that is missing shows nothing yet.
const SILENT_AFTER: u32 = 2;

#[derive(Default)]
struct Silence {
    /// How many reads in a row had no answer.
    unanswered: u32,
    rests_until: Duration,
}

/// Only for this run. After a restart, two reads find it out again.
#[derive(Default)]
pub(super) struct SilentDatabases {
    databases: BTreeMap<String, Silence>,
    /// By pool, which databases gave no answer since one of them last did.
    pools: BTreeMap<String, BTreeSet<String>>,
}

/// The read that had an answer or none.
#[derive(Clone, Copy)]
pub(super) struct AskedDatabase<'a> {
    target: &'a str,
    pool: &'a str,
    is_poll: bool,
}

impl<'a> AskedDatabase<'a> {
    pub fn by_schedule<N>(job: &'a Job<N>) -> Self {
        let is_poll = ScheduleClass::for_schedule(&job.schedule) == ScheduleClass::Incident;
        Self { target: &job.target, pool: &job.resource, is_poll }
    }

    pub fn by_question(job: &'a FocusedJob) -> Self {
        Self { target: &job.target, pool: &job.resource, is_poll: false }
    }
}

impl SilentDatabases {
    pub fn rests_until(&self, target: &str) -> Duration {
        self.databases.get(target).map_or(Duration::ZERO, |silence| silence.rests_until)
    }

    /// Whether this missing answer counts. While polls are answered, a slow read is only a slow read.
    fn counts(&self, read: AskedDatabase<'_>) -> bool {
        read.is_poll || self.databases.contains_key(read.target)
    }

    /// What the outcome of this read means for its pool, which has other databases if it `is_shared`.
    pub fn for_pool(&self, kind: OutcomeKind, read: AskedDatabase<'_>, is_shared: bool) -> OutcomeKind {
        let mut silent = self.pools.get(read.pool).into_iter().flatten();
        let others_silent = silent.any(|target| target != read.target);
        match kind {
            OutcomeKind::DatabaseUnavailable => OutcomeKind::LocalFailure,
            OutcomeKind::Unanswered if is_shared && !others_silent && self.counts(read) => OutcomeKind::LocalFailure,
            OutcomeKind::Unanswered => OutcomeKind::Stopped,
            kind => kind,
        }
    }

    pub fn learn(&mut self, kind: OutcomeKind, read: AskedDatabase<'_>, now: Duration) {
        match kind {
            // Also a refusal is an answer.
            OutcomeKind::Complete | OutcomeKind::LocalFailure => {
                self.databases.remove(read.target);
                self.pools.remove(read.pool);
            }
            OutcomeKind::Unanswered if !self.counts(read) => {}
            OutcomeKind::Unanswered | OutcomeKind::DatabaseUnavailable => {
                let silence = self.databases.entry(read.target.to_owned()).or_default();
                silence.unanswered = silence.unanswered.saturating_add(1);
                if silence.unanswered >= SILENT_AFTER {
                    let rests = silence.unanswered - SILENT_AFTER + 1;
                    silence.rests_until = now.saturating_add(failure_delay(MIN_RESOURCE_GAP_SECONDS, rests));
                }
                if matches!(kind, OutcomeKind::Unanswered) {
                    self.pools.entry(read.pool.to_owned()).or_default().insert(read.target.to_owned());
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
