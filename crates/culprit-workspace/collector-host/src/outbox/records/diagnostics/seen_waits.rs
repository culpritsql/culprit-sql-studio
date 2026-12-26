//! The short waits that the polls of each database saw, by hour and by what the requests waited for. A statement can spend
//! most of an hour in them, and its hour is closed long after the polls have left the queue.
use super::*;
use culprit_model::{UtcInstant, wait_resources::ObservedWaitResource};
use culprit_protocol::{
    blocking::{MAX_SEEN_WAITS, SeenWaits},
    derived_diagnosis::participants::MAX_PARTICIPANT_BYTES,
};

/// The last part of an hour is read soon after its end. A server that was out of reach gets a day.
const KEPT_MS: i64 = 25 * 60 * 60 * 1000;
const MAX_BYTES: i64 = 16 * 1024 * 1024;
/// Everybody who took part in the waits that are kept for one thing.
const MAX_PAGE_BYTES: usize = MAX_SEEN_WAITS * (MAX_PARTICIPANT_BYTES + 4 * 1024);

/// What is kept of one hour for one thing.
pub fn seen_waits_for(
    conn: &JournalRead<'_>,
    controller_key: &str,
    hour: &UtcInstant,
    waited_for: Option<&ObservedWaitResource>,
) -> Result<Option<SeenWaits>> {
    let saved: Option<String> = conn
        .db()
        .query_row(
            "SELECT page FROM diagnostic_seen_waits WHERE controller_key=?1 AND hour=?2 AND waited_for=?3",
            params![controller_key, millis(hour), name_of(waited_for)?],
            |row| row.get(0),
        )
        .optional()
        .map_err(failed_here!())?;
    saved.as_deref().map(capture_journal::decode).transpose()
}

/// What is kept of one hour for the things with the longest waits.
pub fn seen_waits_in(
    conn: &JournalRead<'_>,
    controller_key: &str,
    hour: &UtcInstant,
    most: u32,
) -> Result<Vec<SeenWaits>> {
    let mut query = conn
        .db()
        .prepare(
            "SELECT page FROM diagnostic_seen_waits WHERE controller_key=?1 AND hour=?2
             ORDER BY longest DESC,waited_for LIMIT ?3",
        )
        .map_err(failed_here!())?;
    let rows = query
        .query_map(params![controller_key, millis(hour), most], |row| row.get::<_, String>(0))
        .map_err(failed_here!())?;
    rows.map(|page| capture_journal::decode(&page.map_err(failed_here!())?)).collect()
}

/// Takes the place of what was kept for the same thing. A page that is too large, or that breaks a rule, isn't kept: it
/// only explains an hour, and must not stop the diagnosis of a poll.
pub fn save_seen_waits(tx: &CaptureTx<'_>, controller_key: &str, page: &SeenWaits) -> Result<()> {
    let encoded = encode(page)?;
    if !page.is_valid() || encoded.len() > MAX_PAGE_BYTES {
        return Ok(());
    }
    let longest = page.kept.iter().filter_map(|wait| wait.longest).max().map_or(0, |longest| longest.get());
    tx.db()
        .execute(
            "INSERT INTO diagnostic_seen_waits(controller_key,hour,waited_for,longest,page) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(controller_key,hour,waited_for) DO UPDATE SET longest=excluded.longest,page=excluded.page",
            params![
                controller_key,
                millis(&page.hour),
                name_of(page.waited_for.as_ref())?,
                i64::try_from(longest).unwrap_or(i64::MAX),
                encoded
            ],
        )
        .map_err(failed_here!())?;
    make_room(tx, &page.hour)
}

/// Old hours go first, and in one hour the shortest waits.
fn make_room(tx: &CaptureTx<'_>, newest: &UtcInstant) -> Result<()> {
    let kept_since = millis(newest).saturating_sub(KEPT_MS);
    tx.db().execute("DELETE FROM diagnostic_seen_waits WHERE hour<?1", [kept_since]).map_err(failed_here!())?;
    tx.db()
        .execute(
            "DELETE FROM diagnostic_seen_waits WHERE rowid IN(
               SELECT rowid FROM(
                 SELECT rowid,sum(octet_length(page)) OVER newest AS used FROM diagnostic_seen_waits
                 WINDOW newest AS(ORDER BY hour DESC,longest DESC,rowid ROWS UNBOUNDED PRECEDING))
               WHERE used>?1)",
            [MAX_BYTES],
        )
        .map(drop)
        .map_err(failed_here!())
}

/// Empty if the server doesn't say what it was.
fn name_of(waited_for: Option<&ObservedWaitResource>) -> Result<String> {
    waited_for.map(encode).transpose().map(Option::unwrap_or_default)
}

fn millis(at: &UtcInstant) -> i64 {
    at.datetime().timestamp_millis()
}

#[cfg(test)]
mod tests;
