//! The last answer about each incident. The caller decides what an answer is, and which of them go first.
use super::*;

/// For each row, what SQLite needs beside its columns.
const ROW_BYTES: usize = 64;

pub struct SavedAnswer<'a> {
    pub episode_id: &'a str,
    pub revision: u64,
    /// Seconds since 1970.
    pub saved_at: i64,
    pub answer: &'a str,
}

pub fn read(conn: &JournalRead<'_>, episode_id: &str) -> Result<Option<String>> {
    conn.db()
        .query_row("SELECT answer FROM incident_answers WHERE episode_id=?1", [episode_id], |row| row.get(0))
        .optional()
        .map_err(failed_here!())
}

/// Takes the place of the answer before it. An older one changes nothing.
pub fn save(tx: &CaptureTx<'_>, saved: &SavedAnswer<'_>) -> Result<()> {
    let SavedAnswer { episode_id, revision, saved_at, answer } = saved;
    let revision = i64::try_from(*revision).map_err(|_| locate_error!(integrity()))?;
    let bytes = i64::try_from(episode_id.len() + answer.len() + ROW_BYTES).map_err(|_| locate_error!(integrity()))?;
    tx.db()
        .execute(
            "INSERT INTO incident_answers(episode_id,revision,saved_at,bytes,answer) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(episode_id) DO UPDATE SET
                revision=excluded.revision,saved_at=excluded.saved_at,bytes=excluded.bytes,answer=excluded.answer
             WHERE excluded.revision>=revision",
            params![episode_id, revision, saved_at, bytes, answer],
        )
        .map_err(failed_here!())?;
    Ok(())
}

pub fn forget_before(tx: &CaptureTx<'_>, saved_at: i64) -> Result<()> {
    tx.db().execute("DELETE FROM incident_answers WHERE saved_at<?1", [saved_at]).map_err(failed_here!())?;
    Ok(())
}

/// Removes the oldest ones until the others fit.
pub fn keep_newest(tx: &CaptureTx<'_>, bytes: u64) -> Result<()> {
    while charged_bytes(tx)? > bytes {
        let query = "DELETE FROM incident_answers WHERE episode_id=
            (SELECT episode_id FROM incident_answers ORDER BY saved_at,episode_id LIMIT 1)";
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
CREATE TABLE incident_answers(episode_id TEXT PRIMARY KEY,revision INTEGER NOT NULL CHECK(revision>0),saved_at INTEGER NOT NULL,bytes INTEGER NOT NULL CHECK(bytes>0),answer TEXT NOT NULL);
CREATE INDEX incident_answers_age ON incident_answers(saved_at,episode_id);
";

#[cfg(test)]
mod tests;
