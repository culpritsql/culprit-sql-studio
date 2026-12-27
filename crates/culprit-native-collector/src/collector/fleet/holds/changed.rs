//! A connection that leads to another database than before waits alone, until somebody accepts the new one.
use super::{Holds, scheduler};
use crate::collector::fleet::{FleetJournal, schedule::Scheduler};
use culprit_collector::service::{DatabaseChange, SourceNotice};
use culprit_model::Result;
use culprit_protocol::ChangedDatabase;
use std::time::Duration;

impl Holds {
    /// After a restart each of these connections is read once more, because somebody may have corrected it meanwhile.
    pub async fn look_again(&self, journal: &FleetJournal, scheduler: &Scheduler) -> Result<()> {
        for target in journal.accepted_changes().await? {
            journal.start_over(&target, scheduler.keys_of(&target)).await?;
        }
        journal.forget_changes().await
    }

    pub async fn hold_database(
        &mut self,
        journal: &FleetJournal,
        scheduler: &mut Scheduler,
        database: ChangedDatabase,
        now: Duration,
    ) -> Result<SourceNotice> {
        journal.record_change(&database).await?;
        let change = DatabaseChange { database, state: journal.directory().to_owned() };
        self.changed.insert(change.database.target.clone(), change.clone());
        scheduler.hold_targets(self.changed.keys().cloned().collect());
        let next = now.saturating_add(scheduler::RESOURCE_GAP);
        self.next_check = Some(self.next_check.map_or(next, |at| at.min(next)));
        Ok(SourceNotice::Changed(change))
    }

    /// Its reads wait for somebody to accept that it leads to another database now. Nobody reads the one from before.
    pub fn leads_elsewhere(&self, target: &str) -> bool {
        self.changed.contains_key(target)
    }

    pub async fn start_accepted(
        &mut self,
        journal: &FleetJournal,
        scheduler: &mut Scheduler,
    ) -> Result<Vec<SourceNotice>> {
        let mut started = Vec::new();
        if self.changed.is_empty() {
            return Ok(started);
        }
        for target in journal.accepted_changes().await? {
            journal.start_over(&target, scheduler.keys_of(&target)).await?;
            started.extend(self.changed.remove(&target).map(SourceNotice::Accepted));
        }
        scheduler.hold_targets(self.changed.keys().cloned().collect());
        Ok(started)
    }
}

#[cfg(test)]
mod tests;
