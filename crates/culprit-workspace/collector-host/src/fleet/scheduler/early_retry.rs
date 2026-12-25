//! One slow answer would cost a catalog its whole period of six hours. A read with a long period that ended without its
//! rows is tried again sooner, later each time, until its period is no longer than the wait.
//!
//! Such a retry is an extra read, so a pool gets one at a time and only while it has room.
use super::{Duration, MAX_FAILURE_DELAY, Outcome, OutcomeKind, ScheduledJob, Scheduler, spread};

/// The reads with a shorter period have a backoff of their own, which never gets longer than this.
const FIRST_RETRY: Duration = MAX_FAILURE_DELAY;
/// From the end of an early retry to the start of the next one in its pool. Chosen, not measured.
pub(super) const POOL_GAP: Duration = Duration::from_secs(300);

impl<N> ScheduledJob<N> {
    /// The wait before an early retry, if that is shorter than the usual one. Only a read that has ended and says
    /// nothing against the next try gets one: no refusal, no answer that would be the same again, no busy server and no
    /// read that may still run.
    pub(super) fn early_retry(&self, outcome: &Outcome, usual: Duration) -> Option<Duration> {
        if !matches!(outcome.kind(), OutcomeKind::Stopped) {
            return None;
        }
        let wait = FIRST_RETRY.saturating_mul(1 << self.failures.saturating_sub(1).min(10));
        // Reads that failed together don't come back together.
        let wait = wait.saturating_add(spread(&self.job, self.attempts, wait.as_secs() / 10));
        (wait < usual).then_some(wait)
    }

    /// Whether a saved wait can have been shortened by so much.
    pub(super) fn can_be_early_by(&self, early_by: Duration, failures: u32) -> bool {
        let schedule = &self.job.schedule;
        let usual = u64::from(schedule.every_seconds) + u64::from(schedule.jitter_seconds);
        early_by.is_zero() || (failures > 0 && early_by <= Duration::from_secs(usual))
    }

    /// Whether a read that starts now is an extra one. Once its period is over it is due anyway.
    pub(super) fn is_early_at(&self, start: Duration) -> bool {
        start < self.due.saturating_add(self.early_by)
    }
}

impl<N: Clone + Eq> Scheduler<N> {
    /// When its pool has a turn for this early retry. While the last answer of the pool was that it is full, that is
    /// when the read would be due anyway.
    pub(super) fn early_turn(&self, pending: &ScheduledJob<N>) -> Duration {
        if pending.early_by.is_zero() {
            return Duration::ZERO;
        }
        let regular = pending.due.saturating_add(pending.early_by);
        match self.resources.get(&pending.job.resource) {
            Some(pool) if pool.pressure_failures > 0 => regular,
            pool => pool.map_or(Duration::ZERO, |pool| pool.retry_due).min(regular),
        }
    }
}
