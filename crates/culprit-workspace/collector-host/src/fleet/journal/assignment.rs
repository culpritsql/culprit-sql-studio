//! The targets and reads that this journal was written for. New ones may join them. Whatever is saved belongs to one of
//! them, so none may leave or become another one.
use super::{Files, JOURNAL_VERSION, ScheduleDomain, encode_state, scheduler, state_failed};
use crate::failure::journal_failure;
use crate::fleet::scheduler::{FleetInventory, FleetSchedule, FleetTarget, Scheduler};
use crate::journal_open::{SCHEDULE_JOURNAL_FILENAME, inspection_lock, read_only};
use culprit_model::{Error, Result, locate_error, t};
use culprit_protocol::collector_fleet;
use rusqlite::Connection;
use serde::{Serialize, de::DeserializeOwned};
use std::{path::Path, time::Duration};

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
    /// Take an inventory that has more targets or reads than the saved one. The new ones start like those of a new
    /// journal, and everything saved keeps its progress and its delays.
    pub(super) fn accept<N>(&self, inventory: &FleetInventory<N>, shard: &str) -> Result<()>
    where
        N: Serialize + DeserializeOwned + Clone + Eq,
    {
        let (owner, saved) = read::<N>(&self.connection)?;
        if owner != shard || !keeps_every_read(&saved, inventory, shard) {
            return Err(locate_error!(changed()));
        }
        if super::assignment_key(&saved, shard)? == super::assignment_key(inventory, shard)? {
            return Ok(());
        }
        let transaction = self.connection.unchecked_transaction().map_err(failed)?;
        write(&transaction, inventory, shard)?;
        if let Some(state) = self.scheduler()? {
            // The clock stays where the last run left it. Otherwise the reads would be late by the time without a collector.
            let first = Scheduler::new(inventory, shard)?.initial_state(Duration::ZERO, state.clock.wall)?;
            scheduler::add_first_rows(&transaction, state, first)?;
        }
        transaction.commit().map_err(failed)
    }
}

fn keeps_every_read<N: Eq>(saved: &FleetInventory<N>, wanted: &FleetInventory<N>, shard: &str) -> bool {
    let of_shard = |target: &&FleetTarget<N>| target.shard == shard;
    saved.targets.iter().filter(of_shard).all(|before| {
        let after = wanted.targets.iter().filter(of_shard).find(|target| target.id == before.id);
        after.is_some_and(|after| {
            before.connection == after.connection
                && before.subject == after.subject
                && before.admission_group == after.admission_group
                && before.schedules.iter().all(|schedule| after.schedules.iter().any(|now| continues(schedule, now)))
        })
    })
}

/// More targets share the same time, so each read may come less often and then covers more time at once. A saved delay
/// or an unfinished window never fits a shorter one.
fn continues<N: Eq>(before: &FleetSchedule<N>, after: &FleetSchedule<N>) -> bool {
    use collector_fleet::ScheduledCollection::*;
    let same_read = match (&before.collection, &after.collection) {
        (
            QueryHistory { lookback_seconds, reconcile_seconds },
            QueryHistory { lookback_seconds: longest, reconcile_seconds: recent },
        ) => {
            // Without older history to catch up with, the second lane doesn't exist.
            (lookback_seconds == reconcile_seconds) == (longest == recent)
                && lookback_seconds <= longest
                && reconcile_seconds <= recent
        }
        (
            ResourceHistory { window_seconds, overlap_seconds },
            ResourceHistory { window_seconds: window, overlap_seconds: overlap },
        )
        | (
            DeadlockHistory { window_seconds, overlap_seconds },
            DeadlockHistory { window_seconds: window, overlap_seconds: overlap },
        ) => window_seconds <= window && overlap_seconds == overlap,
        (Activity { policy }, Activity { policy: now }) => policy == now,
        (Snapshot { dataset }, Snapshot { dataset: now }) => dataset == now,
        _ => false,
    };
    same_read
        && before.id == after.id
        && before.budget == after.budget
        && before.jitter_seconds == after.jitter_seconds
        && before.every_seconds <= after.every_seconds
}

#[cfg(test)]
mod tests;
