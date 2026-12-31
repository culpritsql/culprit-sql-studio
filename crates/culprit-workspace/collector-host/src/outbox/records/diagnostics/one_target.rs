//! Which targets of this collector watch the same server, so that only one of them opens an incident that several see.
//! `culprit-checks` decides which one that is.
use super::*;
use culprit_model::UtcInstant;
use culprit_protocol::{CheckpointEpisode, DiagnosticCheckpoint};
use serde::de::DeserializeOwned;

/// Nobody asks for a target that has been silent for so long.
const KEPT_MS: i64 = 25 * 60 * 60 * 1000;
/// Stands for the server itself. No database has an empty name.
const SERVER: &str = "";

/// A target that watches a server or one of its databases.
pub struct WatchedPart<'a> {
    /// The ID that the server proved.
    pub server: &'a str,
    /// `None` for the server itself.
    pub database: Option<&'a str>,
    pub controller_key: &'a str,
    /// The kind of read that says whether this target answers.
    pub read: &'a str,
}

/// Another target on the same server.
pub struct OtherPart<E> {
    pub database: Option<String>,
    /// Its last read of the same kind that answered counts until then. `None` if there is no such read.
    pub answers_until: Option<UtcInstant>,
    /// `None` if it has no incident that goes on.
    pub checkpoint: Option<DiagnosticCheckpoint<E>>,
}

/// A read of this part answered.
pub fn save_answer(tx: &CaptureTx<'_>, part: &WatchedPart<'_>, until: &UtcInstant) -> Result<()> {
    let WatchedPart { server, database, controller_key, read } = part;
    tx.db()
        .execute(
            "INSERT INTO diagnostic_parts(server,database,read,controller_key,answers_until) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(server,database,read) DO UPDATE SET controller_key=excluded.controller_key,
               answers_until=excluded.answers_until",
            params![server, database.unwrap_or(SERVER), read, controller_key, until.millis()],
        )
        .map_err(failed_here!())?;
    forget_silent_parts(tx, until)
}

/// This part has an incident that the others have to find, although its reads don't answer.
pub fn save_part(tx: &CaptureTx<'_>, part: &WatchedPart<'_>, read_at: &UtcInstant) -> Result<()> {
    let WatchedPart { server, database, controller_key, read } = part;
    tx.db()
        .execute(
            "INSERT INTO diagnostic_parts(server,database,read,controller_key,answers_until) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(server,database,read) DO NOTHING",
            params![server, database.unwrap_or(SERVER), read, controller_key, read_at.millis()],
        )
        .map_err(failed_here!())?;
    forget_silent_parts(tx, read_at)
}

fn forget_silent_parts(tx: &CaptureTx<'_>, now: &UtcInstant) -> Result<()> {
    tx.db()
        .execute("DELETE FROM diagnostic_parts WHERE answers_until<?1", [now.millis() - KEPT_MS])
        .map_err(failed_here!())?;
    Ok(())
}

/// Beside a database this is the server, and beside the server all its databases.
pub fn other_parts<E: CheckpointEpisode + DeserializeOwned>(
    conn: &JournalRead<'_>,
    part: &WatchedPart<'_>,
) -> Result<Vec<OtherPart<E>>> {
    let mut query = conn
        .db()
        .prepare(
            "WITH targets AS (
               SELECT database,controller_key,MAX(answers_until) FROM diagnostic_parts
               WHERE server=?1 AND (database='')=?2 GROUP BY database)
             SELECT database,(SELECT answers_until FROM diagnostic_parts p
                 WHERE p.server=?1 AND p.database=t.database AND p.read=?3),
               controller_key,EXISTS(
                 SELECT 1 FROM diagnostic_cases c WHERE c.controller_key=t.controller_key AND c.episode IS NULL)
             FROM targets t ORDER BY database",
        )
        .map_err(failed_here!())?;
    let rows = query
        .query_map(params![part.server, part.database.is_some(), part.read], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, bool>(3)?,
            ))
        })
        .map_err(failed_here!())?;
    rows.map(|row| {
        let (database, answers_until, controller_key, has_open) = row.map_err(failed_here!())?;
        let checkpoint = if has_open { saved_checkpoint(conn, &controller_key)? } else { None };
        Ok(OtherPart {
            database: (database != SERVER).then_some(database),
            answers_until: answers_until
                .map(|until| UtcInstant::from_millis(until).map_err(|_| locate_error!(integrity())))
                .transpose()?,
            checkpoint: checkpoint.map(|(_, checkpoint)| checkpoint),
        })
    })
    .collect()
}

#[cfg(test)]
mod tests;
