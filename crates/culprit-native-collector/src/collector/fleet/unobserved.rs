//! Finds the databases that nobody reads any more although their incidents are still open. One was restored under another
//! name, or somebody took it out of the inventory. It also finds the servers that nobody reads any more because another
//! one answers for their database. No poll can ever end these incidents.

use super::*;
use crate::collector::diagnostics::{Unread, stop_observing};
use culprit_checks::following::UNSEEN_FOR;
use culprit_collector::failing::{Failed, is_its_own};
use culprit_protocol::{CollectionTarget, diagnostic_checkpoint_key};
use std::sync::Arc;

mod servers;

const LOOK_EVERY: Duration = Duration::from_secs(5 * 60);

#[derive(Default)]
pub(super) struct Unobserved {
    next_look: Duration,
    /// By `diagnostic_checkpoint_key`, since when nobody has read this database.
    since: BTreeMap<String, Duration>,
    servers: servers::Servers,
    time: Arc<investigations::RoundTime>,
}

impl Unobserved {
    pub fn is_due(&self, now: Duration) -> bool {
        self.next_look <= now
    }

    /// Each finished read says which server answered, or that none did.
    pub fn heard(&mut self, job: &Work, result: &work::WorkResult, now: Duration) -> Result<()> {
        let (target, turn) = match job {
            Work::Scheduled(job) => (&job.target, Some(servers::Turn::of(&job.schedule))),
            Work::Focused(job) => (&job.target, None),
        };
        if let Some(source) = &result.source {
            return self.servers.answered((target, turn.as_ref()), source, now);
        }
        if let Some(turn) = turn.filter(|_| result.outcome.got_no_answer()) {
            self.servers.missed(target, &turn, now);
        }
        Ok(())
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
        // Until then, somebody may still correct the configuration. The time counts only while this collector runs, so
        // one that was off for a night ends nothing when it starts again.
        let is_over = |since: Duration| now.saturating_sub(since) >= UNSEEN_FOR;
        self.since.iter().filter(|(_, since)| is_over(**since)).map(|(key, _)| key.clone()).collect()
    }
}

impl FleetRunner<'_> {
    /// Ends the incidents of one such database, or of its servers. Whether another one may be left, and whether the
    /// queue has no room.
    pub(super) async fn end_unobserved(&mut self, cancellation: &CancellationToken) -> Result<(bool, bool)> {
        let now = self.started.elapsed();
        self.unobserved.next_look = now + LOOK_EVERY;
        let read = self.databases_read().await?;
        let saved = self.storage.outbox.checkpoint_keys().await?;
        let records = self.storage.outbox.records().clone();
        let is_left = |key: &&String| self.unobserved.servers.is_due(key, &read.readers(key, now));
        let left = saved.iter().filter(is_left).cloned().collect::<Vec<_>>();
        let gone = self.unobserved.overdue(saved, read.all().as_ref(), now);
        let databases = gone.into_iter().map(|key| (key, true)).chain(left.into_iter().map(|key| (key, false)));
        for (key, is_gone) in databases {
            if cancellation.is_cancelled() {
                break;
            }
            if records.waits(Stage::Upkeep, &key) {
                continue;
            }
            let Some(checkpoint) = self.storage.outbox.checkpoint_at(&key).await? else { continue };
            let unread = if is_gone {
                Unread::Database
            } else {
                let readers = read.readers(&key, now);
                let incidents = self.unobserved.servers.unread((&key, &readers), &checkpoint)?;
                if incidents.is_empty() {
                    self.unobserved.servers.settle(&key, &readers);
                    continue;
                }
                Unread::Servers(incidents)
            };
            let time = self.unobserved.time.clone();
            let round = time.begin(self.scheduler.leaves(self.started.elapsed()));
            let work = stop_observing(self.storage.outbox, (&checkpoint, unread), self.storage.recovery, &round);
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

    /// A database that can't be reached at the moment is among them.
    async fn databases_read(&self) -> Result<DatabasesRead> {
        let mut read = DatabasesRead::default();
        for job in self.scheduler.periodic_jobs().filter(|job| !self.holds.leads_elsewhere(&job.target)) {
            let database = if let CollectionSubject::Shared { resource } = &job.subject {
                Some(CollectionTarget::Shared(resource.clone()))
            } else {
                self.journal.load(&job.key).await?.target
            };
            let database = database.map(|database| diagnostic_checkpoint_key(&database, DIAGNOSTIC_CONTROLLER_VERSION));
            read.targets.entry(job.target.clone()).or_default().extend(database.transpose()?);
        }
        Ok(read)
    }
}

/// The databases that the fleet reads, by `diagnostic_checkpoint_key`.
#[derive(Default)]
struct DatabasesRead {
    /// Those of each target. None as long as its connection has never shown where it leads.
    targets: BTreeMap<String, BTreeSet<String>>,
}

impl DatabasesRead {
    /// None if nobody knows all of them.
    fn all(&self) -> Option<BTreeSet<String>> {
        let is_known = self.targets.values().all(|databases| !databases.is_empty());
        is_known.then(|| self.targets.values().flatten().cloned().collect())
    }

    /// The targets that read this database, and those that may.
    fn readers(&self, database: &str, now: Duration) -> servers::Readers {
        let may_read = |databases: &BTreeSet<String>| databases.is_empty() || databases.contains(database);
        let readers = self.targets.iter().filter(|(_, databases)| may_read(databases));
        servers::Readers { targets: readers.map(|(target, _)| target.clone()).collect(), now }
    }
}

#[cfg(test)]
mod tests;
