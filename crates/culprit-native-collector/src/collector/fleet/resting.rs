//! Which pools rest because two of their databases gave no answer. A command can read it beside a running collector, and
//! the incidents say it whose questions wait for such a pool.
use super::*;
use chrono::{DateTime, SecondsFormat, Utc};
use culprit_protocol::RestingPool;

pub(super) struct RestingPools {
    began: DateTime<Utc>,
    /// None until the first read, because the saved list is of the run before.
    told: Option<Vec<RestingPool>>,
}

impl Default for RestingPools {
    fn default() -> Self {
        Self { began: culprit_collector::clock::now(), told: None }
    }
}

impl RestingPools {
    fn seen_by(&self, scheduler: &Scheduler) -> Vec<RestingPool> {
        let resting = |(pool, silence): (&str, &scheduler::PoolSilence)| RestingPool {
            pool: pool.to_owned(),
            since: (self.began + silence.since).to_rfc3339_opts(SecondsFormat::Secs, true),
            databases: silence.databases.clone(),
        };
        scheduler.resting_pools().map(resting).collect()
    }
}

impl FleetRunner<'_> {
    /// After each read, because each can begin such a rest or end it.
    pub(super) async fn tell_resting_pools(&mut self) -> Result<()> {
        let pools = self.resting.seen_by(&self.scheduler);
        if self.resting.told.as_ref() == Some(&pools) {
            return Ok(());
        }
        self.storage.outbox.records().resting_pools(&pools).await?;
        if self.investigations.wait_for_pools(&pools, self.scheduler.focused_keys().len()) {
            self.between.open(between::Piece::Upkeep, self.started.elapsed());
        }
        self.resting.told = Some(pools);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
