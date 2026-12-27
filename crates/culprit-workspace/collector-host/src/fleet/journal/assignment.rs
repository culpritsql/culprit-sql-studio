//! The targets and reads that this journal was written for. New ones may join them, and a target may leave with everything
//! that is saved of it. What is saved of the others belongs to them, so none may become another one.
use super::{Files, JOURNAL_VERSION, ScheduleDomain, encode_state, left, scheduler, state_failed};
use crate::failure::journal_failure;
use crate::fleet::scheduler::{FleetInventory, FleetSchedule, FleetTarget, Scheduler};
use crate::journal_open::{SCHEDULE_JOURNAL_FILENAME, inspection_lock, read_only};
use culprit_model::{Error, Result, locate_error, t};
use culprit_protocol::collector_fleet;
use rusqlite::Connection;
use serde::{Serialize, de::DeserializeOwned};
use std::path::Path;

const MAX_ASSIGNMENT_BYTES: usize = 16 * 1024 * 1024;

fn failed(error: rusqlite::Error) -> Error {
    journal_failure(locate_error!(state_failed()), &error)
}

pub(super) fn changed() -> Error {
    Error::invalid(t!("fleet.assignment_changed"))
}

pub(super) fn install<N: Serialize>(connection: &Connection, inventory: &FleetInventory<N>, shard: &str) -> Result<()> {
    connection
        .execute_batch("CREATE TABLE assignment(id INTEGER PRIMARY KEY CHECK(id=1),inventory_json TEXT NOT NULL);")
        .map_err(failed)?;
    write(connection, inventory, shard)
}

fn write<N: Serialize>(connection: &Connection, inventory: &FleetInventory<N>, shard: &str) -> Result<()> {
    let json = encode_state(&(shard, inventory), MAX_ASSIGNMENT_BYTES)?;
    connection.execute("INSERT OR REPLACE INTO assignment VALUES(1,?1)", [json]).map(drop).map_err(failed)
}

fn read<N: DeserializeOwned>(connection: &Connection) -> Result<(String, FleetInventory<N>)> {
    let json: String =
        connection.query_row("SELECT inventory_json FROM assignment", [], |row| row.get(0)).map_err(failed)?;
    serde_json::from_str(&json).map_err(|_| locate_error!(state_failed()))
}

/// What the collector that owns `directory` read last. None before its first start, and after another release wrote it.
pub fn saved_inventory<N: DeserializeOwned>(directory: &Path, shard: &str) -> Result<Option<FleetInventory<N>>> {
    let path = directory.join(SCHEDULE_JOURNAL_FILENAME);
    if !path.exists() {
        return Ok(None);
    }
    let idle = inspection_lock(&path);
    let journal = read_only(&path, idle.is_some(), state_failed)?;
    let version: i64 = journal.pragma_query_value(None, "user_version", |row| row.get(0)).map_err(failed)?;
    if version != JOURNAL_VERSION {
        return Ok(None);
    }
    let (owner, inventory) = read(&journal)?;
    Ok((owner == shard).then_some(inventory))
}

impl<D: ScheduleDomain> Files<D> {
    /// Take an inventory with other targets than the saved one, or with more reads. The new ones start like those of a new
    /// journal. A target that is missing leaves with all of its progress, and the others keep theirs and their delays.
    pub(super) fn accept<N>(&self, inventory: &FleetInventory<N>, shard: &str) -> Result<()>
    where
        N: Serialize + DeserializeOwned + Clone + Eq,
    {
        let (owner, saved) = read::<N>(&self.connection)?;
        if owner != shard || !keeps_reads_of_the_rest(&saved, inventory, shard) {
            return Err(locate_error!(changed()));
        }
        if super::assignment_key(&saved, shard)? == super::assignment_key(inventory, shard)? {
            return Ok(());
        }
        let transaction = self.connection.unchecked_transaction().map_err(failed)?;
        write(&transaction, inventory, shard)?;
        let gone = of_shard(&saved, shard).filter(|target| same_target(inventory, shard, target).is_none());
        let gone = gone.collect::<Vec<_>>();
        left::remember(&transaction, &gone, of_shard(inventory, shard))?;
        if let Some(state) = self.scheduler()? {
            let gone = gone.iter().map(|target| target.id.as_str()).collect();
            scheduler::change_rows(&transaction, state, Scheduler::new(inventory, shard)?, &gone)?;
        }
        transaction.commit().map_err(failed)
    }
}

fn of_shard<'a, N>(inventory: &'a FleetInventory<N>, shard: &'a str) -> impl Iterator<Item = &'a FleetTarget<N>> {
    inventory.targets.iter().filter(move |target| target.shard == shard)
}

fn same_target<'a, N>(
    inventory: &'a FleetInventory<N>,
    shard: &'a str,
    saved: &FleetTarget<N>,
) -> Option<&'a FleetTarget<N>> {
    of_shard(inventory, shard).find(|target| target.id == saved.id)
}

fn keeps_reads_of_the_rest<N: Eq>(saved: &FleetInventory<N>, wanted: &FleetInventory<N>, shard: &str) -> bool {
    of_shard(saved, shard).all(|before| {
        same_target(wanted, shard, before).is_none_or(|after| {
            before.connection == after.connection
                && before.subject == after.subject
                && before.admission_group == after.admission_group
                && before.schedules.iter().all(|schedule| after.schedules.iter().any(|now| continues(schedule, now)))
        })
    })
}

/// The targets share the same time. With more of them, each read may come less often and then covers more time at once.
/// With fewer it comes more often again.
fn continues<N: Eq>(before: &FleetSchedule<N>, after: &FleetSchedule<N>) -> bool {
    use collector_fleet::ScheduledCollection::*;
    let same_read = match (&before.collection, &after.collection) {
        (
            QueryHistory { lookback_seconds, reconcile_seconds },
            QueryHistory { lookback_seconds: longest, reconcile_seconds: recent },
        ) => {
            // Without older history to catch up with, the second lane doesn't exist.
            (lookback_seconds == reconcile_seconds) == (longest == recent)
        }
        (ResourceHistory { overlap_seconds, .. }, ResourceHistory { overlap_seconds: overlap, .. })
        | (DeadlockHistory { overlap_seconds, .. }, DeadlockHistory { overlap_seconds: overlap, .. }) => {
            overlap_seconds == overlap
        }
        (Activity { policy }, Activity { policy: now }) => policy == now,
        (Snapshot { dataset }, Snapshot { dataset: now }) => dataset == now,
        _ => false,
    };
    same_read && before.id == after.id && before.budget == after.budget && before.jitter_seconds == after.jitter_seconds
}

#[cfg(test)]
mod tests;
