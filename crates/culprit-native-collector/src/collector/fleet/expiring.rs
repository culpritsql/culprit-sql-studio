//! Tells the scheduler when a server drops the oldest samples that nobody has read. The engine declares how long its
//! server keeps them, and the journal knows up to when they have been read.

use super::{FleetRunner, Work, declared::Declared, schedule::Scheduler, work::parse_time};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::Result;
use std::{collections::BTreeMap, time::Duration};

/// How long the servers keep what a schedule reads, by its key in the journal. Without a declared time it isn't here.
#[derive(Default)]
pub(super) struct Retention(BTreeMap<String, TimeDelta>);

impl Retention {
    fn declared(declared: &Declared, scheduler: &Scheduler) -> Self {
        let keeps = scheduler.periodic_jobs().filter_map(|job| {
            let seconds = declared.of(job).find_map(|recipe| recipe.keeps_seconds)?;
            Some((job.key.clone(), TimeDelta::seconds(seconds.into())))
        });
        Self(keeps.collect())
    }
}

/// How long the server still has all that came after `read_until`. None if some of it is gone.
fn left(read_until: &str, keeps: TimeDelta, wall: DateTime<Utc>) -> Result<Option<Duration>> {
    Ok((parse_time(read_until)? + keeps - wall).to_std().ok())
}

impl FleetRunner<'_> {
    /// After a start, what every schedule has read before.
    pub(super) async fn restore_retention(&mut self) -> Result<()> {
        self.retention = Retention::declared(&Declared::new(self.backend, &self.scheduler), &self.scheduler);
        let mut noted = Ok(());
        for key in self.retention.0.keys().cloned().collect::<Vec<_>>() {
            // One that nobody can read here costs no other its place.
            noted = noted.and(self.note_what_expires(&key).await);
        }
        noted
    }

    /// Once a read has ended, whatever became of it.
    pub(super) async fn note_what_is_read(&mut self, work: &Work) -> Result<()> {
        match work {
            Work::Scheduled(job) if self.retention.0.contains_key(&job.key) => self.note_what_expires(&job.key).await,
            _ => Ok(()),
        }
    }

    async fn note_what_expires(&mut self, key: &str) -> Result<()> {
        let Some(keeps) = self.retention.0.get(key) else { return Ok(()) };
        let read_until = self.journal.load(key).await?.last_until;
        let left = read_until.map(|until| left(&until, *keeps, culprit_collector::clock::now())).transpose()?.flatten();
        let now = self.started.elapsed();
        self.scheduler.loses_data_at(key, left.map(|left| now.saturating_add(left)))
    }
}
