//! A database that has left the inventory although its last read was lost. The others of its group wait for that read as
//! before.
use super::{Holds, UnsettledRead};
use crate::collector::fleet::{FleetJournal, schedule::Scheduler};
use culprit_model::Result;

impl Holds {
    pub async fn remember_left(&mut self, journal: &FleetJournal) -> Result<()> {
        self.left = journal.left_connections().await?;
        Ok(())
    }

    /// The group that waits for a read of this connection. None if this shard reads nothing there.
    pub(super) fn group_of<'a>(&'a self, scheduler: &'a Scheduler, connection: &str) -> Option<&'a str> {
        let left = || self.left.get(connection).map(String::as_str).filter(|group| scheduler.reads_from(group));
        scheduler.resource_of(connection).or_else(left)
    }

    /// Such a connection matters only as long as one of its reads may still run.
    pub(super) async fn forget_left(&mut self, journal: &FleetJournal, unsettled: &[UnsettledRead]) -> Result<()> {
        let may_run = |connection: &str| unsettled.iter().any(|read| read.connection == connection);
        let over = self.left.keys().filter(|left| !may_run(left)).cloned().collect::<Vec<_>>();
        if !over.is_empty() {
            journal.forget_left(&over).await?;
            self.left.retain(|connection, _| !over.contains(connection));
        }
        Ok(())
    }
}
