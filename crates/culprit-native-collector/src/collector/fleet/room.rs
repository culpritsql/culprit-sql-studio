//! Which reads the queue has room for. One that doesn't fit keeps its turn, and the others go on.

use super::*;
use culprit_collector_host::outbox::room::{Entrant, QueueRoom, Space};
use scheduler::Due;
use std::sync::OnceLock;

/// A refusal is followed by a fresh look at the queue, so this only keeps two writers from racing in a loop.
pub(super) const RETRY: Duration = Duration::from_secs(1);
/// Nothing makes room in a queue without an archive, so a finite run is told again only once a minute.
pub(super) const WITHOUT_ARCHIVE: Duration = Duration::from_secs(60);

/// One reading of the queue for one turn of the fleet.
pub(super) struct Turn {
    /// None without an archive, or if nobody could look. A read is then tried, and its refusal reported.
    queue: Option<QueueRoom>,
    refusal: OnceLock<Error>,
}
impl Turn {
    /// Nobody could look at the queue.
    pub fn unknown() -> Self {
        Self { queue: None, refusal: OnceLock::new() }
    }
    /// Asked only about reads that could start now, so a refusal is one that delays work.
    pub fn fits(&self, due: Due<'_, NativeDataset>) -> bool {
        let Some(queue) = &self.queue else { return true };
        let (entrant, budget) = match due {
            Due::Scheduled(schedule) => (Entrant::collected(schedule.collection.collection()), &schedule.budget),
            // What the answer will be is known only afterwards. It owes at most what a snapshot owes.
            Due::Focused(job) => (Entrant::Background, &job.budget),
        };
        let admitted = queue.admit(entrant, Space::for_read(budget));
        if let Err(error) = &admitted {
            _ = self.refusal.set(error.clone());
        }
        admitted.is_ok()
    }
    pub fn refusal(&self) -> Option<&Error> {
        self.refusal.get()
    }
    /// The queue was looked at and refused nobody who asked.
    pub fn refused_nobody(&self) -> bool {
        self.queue.is_some() && self.refusal.get().is_none()
    }
}

impl FleetRunner<'_> {
    pub(super) async fn look_for_room(&self) -> Result<Turn> {
        let queue = match self.storage.recovery {
            Some(_) => Some(self.storage.outbox.queue_room().await?),
            None => None,
        };
        Ok(Turn { queue, refusal: OnceLock::new() })
    }

    /// Every other read leaves room for the largest poll. Limits that would refuse a read even in an empty queue are
    /// a mistake in the configuration, and waiting would hide it.
    pub(super) async fn plan_room(&mut self) -> Result<()> {
        let reads = self
            .scheduler
            .schedules()
            .map(|schedule| (Entrant::collected(schedule.collection.collection()), Space::for_read(&schedule.budget)));
        let reads = reads.collect::<Vec<_>>();
        let polls = reads.iter().filter(|(entrant, _)| *entrant == Entrant::Poll).map(|(_, need)| *need);
        self.storage.outbox.keep_room_for_poll(polls.max_by_key(|need| need.bytes)).await?;
        let queue = self.storage.outbox.queue_room().await?;
        for (entrant, need) in reads {
            if !queue.could_admit(entrant, need) {
                return Err(locate_error!(OutboxProblem::InvalidLimits.error(), "fleet.room.limits_hold_every_read"));
            }
        }
        Ok(())
    }
}
