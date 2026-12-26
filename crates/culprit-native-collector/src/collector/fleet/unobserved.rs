//! Finds the databases that nobody reads any more although their incidents are still open. One was restored under another
//! name, or somebody took it out of the inventory. No poll can ever end these incidents.

use super::*;
use crate::collector::diagnostics::stop_observing;
use culprit_collector::failing::{Failed, is_its_own};
use culprit_protocol::{CollectionTarget, diagnostic_checkpoint_key};
use std::sync::Arc;

/// Until then, somebody may still correct the configuration. The time counts only while this collector runs, so one that
/// was off for a night ends nothing when it starts again.
const UNREAD_FOR: Duration = Duration::from_secs(60 * 60);
const LOOK_EVERY: Duration = Duration::from_secs(5 * 60);

#[derive(Default)]
pub(super) struct Unobserved {
    next_look: Duration,
    /// By `diagnostic_checkpoint_key`, since when nobody has read this database.
    since: BTreeMap<String, Duration>,
    time: Arc<investigations::RoundTime>,
}

impl Unobserved {
    pub fn is_due(&self, now: Duration) -> bool {
        self.next_look <= now
    }

    /// Those of `saved` that nobody has read for long enough. `read` are the databases that the fleet reads. None means
    /// that nobody knows all of them.
    fn overdue(&mut self, saved: Vec<String>, read: Option<&BTreeSet<String>>, now: Duration) -> Vec<String> {
        let unread = |key: &String| read.is_some_and(|read| !read.contains(key));
        let before = std::mem::take(&mut self.since);
        self.since = saved
            .into_iter()
            .filter(unread)
            .map(|key| {
                let since = before.get(&key).copied().unwrap_or(now);
                (key, since)
            })
            .collect();
        let is_over = |since: Duration| now.saturating_sub(since) >= UNREAD_FOR;
        self.since.iter().filter(|(_, since)| is_over(**since)).map(|(key, _)| key.clone()).collect()
    }
}

impl FleetRunner<'_> {
    /// Ends the incidents of one such database. Whether another one may be left, and whether the queue has no room.
    pub(super) async fn end_unobserved(&mut self, cancellation: &CancellationToken) -> Result<(bool, bool)> {
        let now = self.started.elapsed();
        self.unobserved.next_look = now + LOOK_EVERY;
        let read = self.databases_read().await?;
        let saved = self.storage.outbox.checkpoint_keys().await?;
        let records = self.storage.outbox.records().clone();
        for key in self.unobserved.overdue(saved, read.as_ref(), now) {
            if cancellation.is_cancelled() {
                break;
            }
            if records.waits(Stage::Upkeep, &key) {
                continue;
            }
            let Some(checkpoint) = self.storage.outbox.checkpoint_at(&key).await? else { continue };
            let time = self.unobserved.time.clone();
            let round = time.begin(self.scheduler.leaves(self.started.elapsed()));
            let work = stop_observing(self.storage.outbox, &checkpoint, self.storage.recovery, &round);
            let ended = time.run(&round, cancellation, Box::pin(work)).await;
            match self.storage.outbox.finish_step(ended.map_err(Error::from)).await {
                Ok(false) => {}
                Ok(true) => {
                    records.went_well(Stage::Upkeep, &key).await?;
                    return Ok((true, false));
                }
                Err(error) if self.storage.outbox.refused_for_room(&error) => return Ok((false, true)),
                // The next look tries it again.
                Err(error) if is_its_own(&error) => {
                    let failed = Failed { is_own_fault: true, ..Failed::new(Stage::Upkeep, &key) };
                    records.failed(failed, &error).await?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok((false, false))
    }

    /// The databases that the fleet reads, by `diagnostic_checkpoint_key`. One that can't be reached at the moment is
    /// among them. None as long as a connection has never shown where it leads.
    async fn databases_read(&self) -> Result<Option<BTreeSet<String>>> {
        let (mut read, mut known, mut silent) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for job in self.scheduler.periodic_jobs().filter(|job| !self.holds.leads_elsewhere(&job.target)) {
            let database = if let CollectionSubject::Shared { resource } = &job.subject {
                Some(CollectionTarget::Shared(resource.clone()))
            } else {
                self.journal.load(&job.key).await?.target
            };
            match database {
                Some(database) => {
                    read.insert(diagnostic_checkpoint_key(&database, DIAGNOSTIC_CONTROLLER_VERSION)?);
                    known.insert(&job.target);
                }
                None => _ = silent.insert(&job.target),
            }
        }
        Ok(silent.is_subset(&known).then_some(read))
    }
}

#[cfg(test)]
mod tests;
