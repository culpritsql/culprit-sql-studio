//! What the analysis of a capture said about its hour. It waits here until the incidents of the statements are up to date,
//! and so does the capture, because an incident needs its rows.
use super::*;
use culprit_protocol::RecordedHour;

#[derive(Clone)]
pub struct WaitingHour {
    number: i64,
    pub observation_id: String,
    /// Its database. The hours of one database follow one another.
    pub connection: String,
    recorded: String,
}
impl WaitingHour {
    /// The name of this piece of work, for whoever keeps what failed.
    pub fn piece(&self) -> String {
        format!("{}/{}", self.observation_id, self.number)
    }
    pub fn recorded(&self) -> Result<RecordedHour> {
        serde_json::from_str(&self.recorded).map_err(|_| locate_error!(integrity()))
    }
}

/// Only a capture that the controller diagnoses can open an incident. A later analysis of the same one replaces the
/// earlier. The caller's transaction also saves the hour's numbers.
pub fn save_hour(tx: &CaptureTx<'_>, observation_id: &str, recorded: &RecordedHour) -> Result<()> {
    let is_diagnosed: bool = tx
        .db()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM diagnostic_inputs WHERE observation_id=?1 AND evidence_only=0)",
            [observation_id],
            |row| row.get(0),
        )
        .map_err(failed_here!())?;
    if !is_diagnosed {
        return Ok(());
    }
    // An earlier analysis can have found the texts in another capture.
    let known: Option<i64> = tx
        .db()
        .query_row(
            "SELECT number FROM diagnostic_hours WHERE observation_id=?1 AND history=?2",
            params![observation_id, encode(&recorded.history)?],
            |row| row.get(0),
        )
        .optional()
        .map_err(failed_here!())?;
    if let Some(number) = known {
        capture_journal::unpin_owner(tx, &hour_owner(number))?;
    }
    let number: i64 = tx
        .db()
        .query_row(
            "INSERT INTO diagnostic_hours(observation_id,history,recorded) VALUES(?1,?2,?3)
             ON CONFLICT(observation_id,history) DO UPDATE SET recorded=excluded.recorded RETURNING number",
            params![observation_id, encode(&recorded.history)?, encode(recorded)?],
            |row| row.get(0),
        )
        .map_err(failed_here!())?;
    let owner = hour_owner(number);
    let texts = recorded.texts.iter().map(|text| text.row.capture.observation_id.as_str());
    std::iter::once(observation_id).chain(texts).try_for_each(|id| capture_journal::pin(tx, &owner, id))
}

/// The oldest one whose own diagnosis is done, of a database that isn't `resting`.
pub fn next_hour(conn: &JournalRead<'_>, controller_version: u32, resting: &[String]) -> Result<Option<WaitingHour>> {
    conn.db()
        .query_row(
            "SELECT h.number,h.observation_id,i.connection,h.recorded FROM diagnostic_hours h
             JOIN diagnostic_inputs i ON i.observation_id=h.observation_id
             WHERE i.acknowledged=1 AND i.controller_version=?1 AND i.connection NOT IN (SELECT value FROM json_each(?2))
             ORDER BY h.number LIMIT 1",
            params![controller_version, encode(&resting)?],
            |row| {
                Ok(WaitingHour {
                    number: row.get(0)?,
                    observation_id: row.get(1)?,
                    connection: row.get(2)?,
                    recorded: row.get(3)?,
                })
            },
        )
        .optional()
        .map_err(failed_here!())
}

/// What waits for this capture, for each history that it has.
pub fn hours_of(conn: &JournalRead<'_>, observation_id: &str) -> Result<Vec<RecordedHour>> {
    let mut query = conn
        .db()
        .prepare("SELECT recorded FROM diagnostic_hours WHERE observation_id=?1 ORDER BY number")
        .map_err(failed_here!())?;
    let rows = query.query_map([observation_id], |row| row.get::<_, String>(0)).map_err(failed_here!())?;
    rows.map(|row| serde_json::from_str(&row.map_err(failed_here!())?).map_err(|_| locate_error!(integrity())))
        .collect()
}

/// Its incidents are up to date, so its capture may leave.
pub fn remove_hour(tx: &CaptureTx<'_>, hour: &WaitingHour) -> Result<()> {
    tx.db().execute("DELETE FROM diagnostic_hours WHERE number=?1", [hour.number]).map_err(failed_here!())?;
    capture_journal::unpin_owner(tx, &hour_owner(hour.number))
}

/// Its rows can't be read any more, so its hour opens no incident.
pub(super) fn discard_hours(tx: &CaptureTx<'_>, observation_id: &str) -> Result<()> {
    let mut query = tx
        .db()
        .prepare("DELETE FROM diagnostic_hours WHERE observation_id=?1 RETURNING number")
        .map_err(failed_here!())?;
    let numbers: Vec<i64> =
        query.query_map([observation_id], |row| row.get(0)).and_then(Iterator::collect).map_err(failed_here!())?;
    numbers.into_iter().try_for_each(|number| capture_journal::unpin_owner(tx, &hour_owner(number)))
}

fn hour_owner(number: i64) -> String {
    format!("analyzed-hour:{number}")
}

#[cfg(test)]
mod tests;
