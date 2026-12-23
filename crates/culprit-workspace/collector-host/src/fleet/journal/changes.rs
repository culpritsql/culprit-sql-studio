//! Connections that lead to another database than before. Somebody can accept the new one while a collector runs.

use super::{Files, JOURNAL_VERSION, ScheduleDomain, ScheduleJournal, definitions, encode_state, state_failed};
use crate::durable_fs;
use crate::failure::{io_failure_at, journal_failure};
use crate::journal_open::{SCHEDULE_JOURNAL_FILENAME, open_writer};
use culprit_model::{Error, Result, locate_error, t};
use culprit_protocol::ChangedDatabase;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{path::Path, time::Duration};

const MAX_CHANGE_BYTES: usize = 64 * 1024;
/// A running collector writes in the same file, and each of its writes is short.
const WAIT_FOR_COLLECTOR: Duration = Duration::from_secs(5);

fn failed(error: rusqlite::Error) -> Error {
    journal_failure(locate_error!(state_failed()), &error)
}

pub(super) fn install(connection: &Connection) -> Result<()> {
    connection
        .execute_batch(
            "CREATE TABLE changed_databases(
        target TEXT PRIMARY KEY, connection TEXT NOT NULL, change_json TEXT NOT NULL,
        accepted INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;",
        )
        .map_err(failed)
}

impl<D: ScheduleDomain> ScheduleJournal<D> {
    /// Keep the change for the command that accepts it.
    pub async fn record_change(&self, change: &ChangedDatabase) -> Result<()> {
        let json = encode_state(change, MAX_CHANGE_BYTES)?;
        self.files
            .run(|| {
                let (target, connection) = (change.target.clone(), change.connection.clone());
                move |files| {
                    let insert =
                        "INSERT OR REPLACE INTO changed_databases(target,connection,change_json) VALUES(?1,?2,?3)";
                    files.connection.execute(insert, params![target, connection, json]).map(drop).map_err(failed)
                }
            })
            .await
    }

    /// The targets whose new database somebody has accepted.
    pub async fn accepted_changes(&self) -> Result<Vec<String>> {
        self.files.run(|| |files| files.accepted_changes()).await
    }

    /// Forget how far the reads of the old database got, and the texts of its queries. Its recorded gaps stay, and so
    /// does everything in the archive.
    pub async fn start_over(&self, target: &str, jobs: Vec<String>) -> Result<()> {
        self.files
            .run(|| {
                let target = target.to_owned();
                move |files| files.start_over(&target, &jobs)
            })
            .await
    }

    /// The next read of these connections says again where they lead, so a corrected one goes on by itself.
    pub async fn forget_changes(&self) -> Result<()> {
        self.files
            .run(|| |files| files.connection.execute("DELETE FROM changed_databases", []).map(drop).map_err(failed))
            .await
    }
}

impl<D: ScheduleDomain> Files<D> {
    fn accepted_changes(&self) -> Result<Vec<String>> {
        let mut statement = self
            .connection
            .prepare_cached("SELECT target FROM changed_databases WHERE accepted=1 ORDER BY target")
            .map_err(failed)?;
        let targets = statement.query_map([], |row| row.get(0)).map_err(failed)?;
        targets.collect::<std::result::Result<_, _>>().map_err(failed)
    }

    fn start_over(&mut self, target: &str, jobs: &[String]) -> Result<()> {
        let transaction = self.connection.transaction().map_err(failed)?;
        for job in jobs {
            transaction.execute("DELETE FROM jobs WHERE id=?1", [job]).map_err(failed)?;
            definitions::forget(&transaction, job)?;
        }
        transaction.execute("DELETE FROM changed_databases WHERE target=?1", [target]).map_err(failed)?;
        transaction.commit().map_err(failed)
    }
}

/// Say that the new database behind this connection is right. The collector that owns `directory` starts over with it
/// within a minute, or when it starts.
pub fn accept_database(directory: &Path, connection: &str) -> Result<ChangedDatabase> {
    let path = directory.join(SCHEDULE_JOURNAL_FILENAME);
    durable_fs::regular_file(&path).map_err(|io| io_failure_at(locate_error!(state_failed()), &io, &path))?;
    let mut journal = open_writer(&path, state_failed)?;
    journal.busy_timeout(WAIT_FOR_COLLECTOR).map_err(failed)?;
    let transaction = journal.transaction_with_behavior(TransactionBehavior::Immediate).map_err(failed)?;
    let version: i64 = transaction.pragma_query_value(None, "user_version", |row| row.get(0)).map_err(failed)?;
    if version != JOURNAL_VERSION {
        return Err(locate_error!(state_failed()));
    }
    let change: Option<String> = transaction
        .query_row("SELECT change_json FROM changed_databases WHERE connection=?1", [connection], |row| row.get(0))
        .optional()
        .map_err(failed)?;
    let change = change.ok_or_else(|| {
        let directory = directory.display().to_string();
        Error::invalid(t!("collector.source.database_not_held", connection = connection, state = directory))
    })?;
    let change = serde_json::from_str(&change).map_err(|_| locate_error!(state_failed()))?;
    transaction.execute("UPDATE changed_databases SET accepted=1 WHERE connection=?1", [connection]).map_err(failed)?;
    transaction.commit().map_err(failed)?;
    Ok(change)
}
