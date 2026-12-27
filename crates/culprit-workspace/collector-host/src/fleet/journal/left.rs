//! Connections that have left the inventory. The last read of one may still run on the server that it shared with others,
//! so its group stays known until that read has ended.
use super::{Files, ScheduleDomain, ScheduleJournal, state_failed};
use crate::failure::journal_failure;
use crate::fleet::scheduler::FleetTarget;
use culprit_model::{Error, Result, locate_error};
use rusqlite::{Connection, params};
use std::collections::BTreeMap;

fn failed(error: rusqlite::Error) -> Error {
    journal_failure(locate_error!(state_failed()), &error)
}

pub(super) fn install(connection: &Connection) -> Result<()> {
    connection
        .execute_batch(
            "CREATE TABLE left_connections(connection TEXT PRIMARY KEY, admission_group TEXT NOT NULL) WITHOUT ROWID;",
        )
        .map_err(failed)
}

/// `gone` are the targets that leave now, and `wanted` those that are read from now on. A connection that is read has the
/// group that the inventory gives it.
pub(super) fn remember<'a, N: 'a>(
    connection: &Connection,
    gone: &[&FleetTarget<N>],
    wanted: impl Iterator<Item = &'a FleetTarget<N>>,
) -> Result<()> {
    for target in gone {
        let insert = "INSERT OR REPLACE INTO left_connections VALUES(?1,?2)";
        connection.execute(insert, params![target.connection, target.admission_group]).map_err(failed)?;
    }
    for target in wanted {
        forget(connection, &target.connection)?;
    }
    Ok(())
}

fn forget(connection: &Connection, left: &str) -> Result<()> {
    connection.execute("DELETE FROM left_connections WHERE connection=?1", [left]).map(drop).map_err(failed)
}

impl<D: ScheduleDomain> ScheduleJournal<D> {
    /// The group of each connection that has left and whose last read may still run.
    pub async fn left_connections(&self) -> Result<BTreeMap<String, String>> {
        self.files.run(|| |files| files.left_connections()).await
    }

    /// Nothing of these runs any more.
    pub async fn forget_left(&self, connections: &[String]) -> Result<()> {
        self.files
            .run(|| {
                let connections = connections.to_vec();
                move |files| {
                    let transaction = files.connection.transaction().map_err(failed)?;
                    for left in &connections {
                        forget(&transaction, left)?;
                    }
                    transaction.commit().map_err(failed)
                }
            })
            .await
    }
}

impl<D: ScheduleDomain> Files<D> {
    fn left_connections(&self) -> Result<BTreeMap<String, String>> {
        let mut statement = self
            .connection
            .prepare_cached("SELECT connection,admission_group FROM left_connections")
            .map_err(failed)?;
        let left = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?))).map_err(failed)?;
        left.collect::<rusqlite::Result<_>>().map_err(failed)
    }
}
