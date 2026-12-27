//! The last answer about each incident. The caller decides what an answer is, and when an incident is over.
use super::*;

/// For each row, what SQLite needs beside its columns.
const ROW_BYTES: usize = 64;

pub struct SavedAnswer<'a> {
    pub episode_id: &'a str,
    pub revision: u64,
    /// Seconds since 1970.
    pub saved_at: i64,
    /// The incident goes on. Then its answer isn't too old, however long ago it was made.
    pub is_open: bool,
    pub answer: &'a str,
    /// The capture that takes it to its readers.
    pub output: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LastAnswer {
    Kept(String),
    /// It had to go to make room.
    NotKept,
}

pub fn read(conn: &JournalRead<'_>, episode_id: &str) -> Result<Option<LastAnswer>> {
    conn.db()
        .query_row("SELECT answer FROM incident_answers WHERE episode_id=?1", [episode_id], |row| {
            row.get::<_, Option<String>>(0)
        })
        .optional()
        .map(|found| found.map(|answer| answer.map_or(LastAnswer::NotKept, LastAnswer::Kept)))
        .map_err(failed_here!())
}

/// The condition that the last answer about an incident is still kept and has its last news. For the other tables that
/// follow incidents: `row` is their row, with the columns `incident` and `revision`.
pub(super) fn is_kept_for(row: &str) -> String {
    has_the_news(row, "answer")
}

/// The condition that the readers have the last news about an incident, or will get it. Whether the answer is still kept
/// here doesn't matter.
pub(super) fn was_told(row: &str) -> String {
    has_the_news(row, "output")
}

/// A later revision that says nothing new has it as well.
fn has_the_news(row: &str, column: &str) -> String {
    format!(
        "EXISTS(SELECT 1 FROM incident_answers a
           WHERE a.episode_id={row}.incident AND a.revision>={row}.revision AND a.{column} IS NOT NULL)"
    )
}

/// The archive never gets this capture, or the warehouse doesn't. If it is an analysis, nobody was told what it says. Later
/// analyses still know it.
pub fn output_is_lost(tx: &CaptureTx<'_>, output: &str) -> Result<()> {
    let query = "UPDATE incident_answers SET output=NULL WHERE output=?1";
    tx.db().execute(query, [output]).map(drop).map_err(failed_here!())
}

/// Takes the place of the answer before it. An older one changes nothing.
pub fn save(tx: &CaptureTx<'_>, saved: &SavedAnswer<'_>) -> Result<()> {
    let SavedAnswer { episode_id, revision, saved_at, is_open, answer, output } = saved;
    let revision = i64::try_from(*revision).map_err(|_| locate_error!(integrity()))?;
    let bytes = i64::try_from(episode_id.len() + answer.len() + output.len() + ROW_BYTES)
        .map_err(|_| locate_error!(integrity()))?;
    tx.db()
        .execute(
            "INSERT INTO incident_answers(episode_id,revision,saved_at,is_open,bytes,answer,output)
             VALUES(?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(episode_id) DO UPDATE SET
                revision=excluded.revision,saved_at=excluded.saved_at,is_open=excluded.is_open,bytes=excluded.bytes,
                answer=excluded.answer,output=excluded.output
             WHERE excluded.revision>=revision",
            params![episode_id, revision, saved_at, is_open, bytes, answer, output],
        )
        .map_err(failed_here!())?;
    Ok(())
}

pub fn forget_ended_before(tx: &CaptureTx<'_>, saved_at: i64) -> Result<()> {
    let query = "DELETE FROM incident_answers WHERE NOT is_open AND saved_at<?1";
    tx.db().execute(query, [saved_at]).map_err(failed_here!())?;
    Ok(())
}

/// Removes answers until the others fit: those about incidents that are over first, and of each kind the oldest. That there
/// was one is remembered as long as there is room for that.
pub fn make_room(tx: &CaptureTx<'_>, bytes: u64) -> Result<()> {
    while charged_bytes(tx)? > bytes {
        let query = format!(
            "UPDATE incident_answers SET answer=NULL,bytes=length(episode_id)+coalesce(length(output),0)+{ROW_BYTES}
             WHERE episode_id=
             (SELECT episode_id FROM incident_answers WHERE answer IS NOT NULL ORDER BY is_open,saved_at,episode_id LIMIT 1)"
        );
        if tx.db().execute(&query, []).map_err(failed_here!())? > 0 {
            continue;
        }
        let query = "DELETE FROM incident_answers WHERE episode_id=
            (SELECT episode_id FROM incident_answers ORDER BY is_open,saved_at,episode_id LIMIT 1)";
        tx.db().execute(query, []).map_err(failed_here!())?;
    }
    Ok(())
}

pub fn charged_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    let bytes: i64 = conn
        .db()
        .query_row("SELECT coalesce(sum(bytes),0) FROM incident_answers", [], |row| row.get(0))
        .map_err(failed_here!())?;
    repository::bytes_from_sql(bytes)
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE incident_answers(episode_id TEXT PRIMARY KEY,revision INTEGER NOT NULL CHECK(revision>0),saved_at INTEGER NOT NULL,is_open INTEGER NOT NULL CHECK(is_open IN (0,1)),bytes INTEGER NOT NULL CHECK(bytes>0),answer TEXT,output TEXT);
CREATE INDEX incident_answers_age ON incident_answers(is_open,saved_at,episode_id);
";

#[cfg(test)]
mod tests;
