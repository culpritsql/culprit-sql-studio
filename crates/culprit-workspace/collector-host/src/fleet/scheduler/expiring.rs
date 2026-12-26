//! A server drops its old samples after a while, and what nobody has read by then is gone for ever. So a read that is
//! about to lose data goes before everything but the polls.
use super::{Duration, FocusedAdmission, Result, ScheduledJob, Scheduler};

/// How many of its own periods before the loss a read goes first. One would leave a single try.
const LAST_PERIODS: u32 = 2;

impl<N> ScheduledJob<N> {
    /// From when on this read is about to lose data. None if nobody knows how long its source keeps it. Also none if
    /// what nobody had read is gone already, because no hurry brings that back.
    pub(super) fn expires_from(&self, now: Duration) -> Option<Duration> {
        let loses_at = self.loses_at.filter(|at| now < *at)?;
        let period = Duration::from_secs(u64::from(self.job.schedule.every_seconds));
        Some(loses_at.saturating_sub(period * LAST_PERIODS))
    }

    pub(super) fn is_expiring(&self, now: Duration) -> bool {
        self.expires_from(now).is_some_and(|from| from <= now)
    }
}

impl<N: Clone + Eq> Scheduler<N> {
    /// Remember when the source drops the oldest data that this read hasn't brought yet. It changes only the order of
    /// the reads that are due.
    pub fn loses_data_at(&mut self, key: &str, at: Option<Duration>) -> Result<()> {
        let index = self.static_index(key)?;
        self.jobs[index].loses_at = at;
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn loses_at(&self, key: &str) -> Option<Duration> {
        self.jobs.iter().find(|pending| pending.job.key == key)?.loses_at
    }

    /// A new wait may be over in seconds, so the first question about one goes before a read that is about to lose data.
    /// The next question waits until that read had its turn.
    pub(super) fn goes_before_expiring(&self, question: &FocusedAdmission, read: &ScheduledJob<N>) -> bool {
        let last = self.resources.values().filter_map(|pool| pool.last_reads.last_question()).max();
        self.may_hurry(question) && last <= Some(read.in_line_since())
    }
}
