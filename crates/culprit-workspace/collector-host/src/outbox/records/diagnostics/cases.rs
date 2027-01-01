//! Which incidents a later read can say more about: those that go on, and those that ended not long ago with the state
//! they ended in, because the checkpoint of their database doesn't have them any more.
//!
//! That is a read of the query history, and one of the statement counters together with the reads before it. Such a read
//! waits here with its capture until every incident of its database was compared with it. The newest one of a
//! database stays for the incidents that open next.
use super::*;
use crate::outbox::records::answers::{self, LastAnswer};
use culprit_model::{UtcInstant, serialization::json_size};
use culprit_protocol::EpisodeRevision;
use serde::de::DeserializeOwned;
use std::collections::BTreeSet;

/// So long an incident that is over can still get a better answer, and so long a read waits.
const KEPT_MS: i64 = 24 * 60 * 60 * 1000;
/// So long a read waits for the first answer of an incident.
const ANSWERED_WITHIN_MS: i64 = 60 * 60 * 1000;
const MAX_CASES: i64 = 2_048;
const MAX_CASES_BYTES: i64 = 16 * 1024 * 1024;
const MAX_EPISODE_BYTES: usize = 64 * 1024;
const READ_OWNER: &str = "later-read:";

/// The state in which a step left an incident.
pub struct CaseStep<'a, E> {
    pub incident: &'a str,
    /// The newest revision that says something new. The queue analyzes no other one.
    pub news: EpisodeRevision,
    /// The whole incident if it's over. Any other one is in the checkpoint of its database.
    pub over: Option<&'a E>,
    /// The ID of the server on which it was seen, if the read knew it.
    pub server: Option<String>,
}

/// A read that can say more about incidents that are known already.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaterRead {
    number: i64,
    pub observation_id: String,
    controller_key: String,
    /// Its database. The reads of one database follow one another.
    pub connection: String,
    /// It says something only together with the reads before it, so it's kept with them.
    pub is_compared: bool,
}

/// An incident that wasn't compared with a read yet.
pub struct WaitingCase<A, E> {
    /// What was said last about it.
    pub answer: A,
    /// `None` if it goes on, because then the checkpoint has it.
    pub over: Option<E>,
}

/// Belongs to the transaction that replaces the checkpoint. `capture` has these steps. `open` are the incidents that the
/// new one has. One that left it without an end can't be continued, so nothing is kept of it. Neither is it of one that is
/// too large.
pub fn follow_cases<E: serde::Serialize>(
    tx: &CaptureTx<'_>,
    controller_key: &str,
    capture: &str,
    open: &BTreeSet<&str>,
    steps: &[CaseStep<'_, E>],
    now: &UtcInstant,
) -> Result<()> {
    for step in steps {
        let over =
            step.over.filter(|episode| json_size(*episode, MAX_EPISODE_BYTES).is_ok()).map(encode).transpose()?;
        if step.over.is_some() && over.is_none() {
            forget(tx, step.incident)?;
            continue;
        }
        tx.db()
            .execute(
                "INSERT INTO diagnostic_cases(incident,controller_key,changed_at,revision,episode,server,news_in)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(incident) DO UPDATE SET changed_at=excluded.changed_at,
                   news_in=CASE WHEN excluded.revision>revision THEN excluded.news_in ELSE news_in END,
                   revision=excluded.revision,episode=excluded.episode,server=excluded.server",
                params![step.incident, controller_key, millis(now), number(step.news)?, over, step.server, capture],
            )
            .map_err(failed_here!())?;
    }
    for incident in open_cases(tx, controller_key)?.iter().filter(|incident| !open.contains(incident.as_str())) {
        forget(tx, incident)?;
    }
    tidy(tx, now)
}

/// Whether nobody was told the last news about this incident and nobody will be: its analysis failed, or it was lost before
/// a reader had it. Then the next step goes out, also if it says nothing new itself. `capture` has that step.
///
/// A queue that starts again from the archive doesn't know what was told. So the first step of each open incident goes out
/// there as well, once and even if it says nothing new. A reader loses nothing by getting something twice, but does by
/// never getting it.
pub fn is_owed(conn: &JournalRead<'_>, incident: &str, capture: &str) -> Result<bool> {
    let was_told = answers::was_told("c");
    let query = format!(
        "SELECT NOT {was_told} AND NOT EXISTS(
           SELECT 1 FROM synthesis_jobs WHERE primary_id=c.news_in AND primary_id<>?2)
         FROM diagnostic_cases c WHERE c.incident=?1"
    );
    let is_owed = conn.db().query_row(&query, [incident, capture], |row| row.get(0)).optional();
    Ok(is_owed.map_err(failed_here!())?.unwrap_or(true))
}

/// An incident that is over, as its last step left it.
pub fn closed_case<E: DeserializeOwned>(conn: &JournalRead<'_>, incident: &str) -> Result<Option<E>> {
    let saved: Option<Option<String>> = conn
        .db()
        .query_row("SELECT episode FROM diagnostic_cases WHERE incident=?1", [incident], |row| row.get(0))
        .optional()
        .map_err(failed_here!())?;
    saved.flatten().as_deref().map(capture_journal::decode).transpose()
}

/// Whether this outbox follows an incident that isn't over.
pub fn is_open_case(conn: &JournalRead<'_>, incident: &str) -> Result<bool> {
    conn.db()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM diagnostic_cases WHERE incident=?1 AND episode IS NULL)",
            [incident],
            |row| row.get(0),
        )
        .map_err(failed_here!())
}

/// The answers about incidents that were saved since then, the newest first and at most so many: those with this key, and
/// those that were seen on this server in any of its databases.
pub fn answers_since<A: DeserializeOwned>(
    conn: &JournalRead<'_>,
    controller_key: &str,
    server: &str,
    since: &UtcInstant,
    most: u32,
) -> Result<Vec<A>> {
    let mut query = conn
        .db()
        .prepare(
            "SELECT a.answer FROM diagnostic_cases c JOIN incident_answers a ON a.episode_id=c.incident
             WHERE (c.controller_key=?1 OR c.server=?2) AND a.saved_at>=?3 AND a.answer IS NOT NULL
             ORDER BY a.saved_at DESC,c.incident LIMIT ?4",
        )
        .map_err(failed_here!())?;
    let since = since.datetime().timestamp();
    let answers = query
        .query_map(params![controller_key, server, since, most], |row| row.get::<_, String>(0))
        .map_err(failed_here!())?;
    answers.map(|answer| capture_journal::decode(&answer.map_err(failed_here!())?)).collect()
}

/// `before` are the captures that it's compared with. They stay as long as it does.
pub fn add_later_read(
    tx: &CaptureTx<'_>,
    controller_key: &str,
    observation_id: &str,
    before: &[String],
    now: &UtcInstant,
) -> Result<()> {
    let number: Option<i64> = tx
        .db()
        .query_row(
            "INSERT INTO diagnostic_later_reads(observation_id,controller_key,added_at) VALUES(?1,?2,?3)
             ON CONFLICT(observation_id) DO NOTHING RETURNING number",
            params![observation_id, controller_key, millis(now)],
            |row| row.get(0),
        )
        .optional()
        .map_err(failed_here!())?;
    if let Some(number) = number {
        let owner = read_owner(number);
        for capture in before.iter().map(String::as_str).chain([observation_id]) {
            capture_journal::pin(tx, &owner, capture)?;
        }
    }
    tidy(tx, now)
}

/// The captures that this one is compared with: those that wait for its own diagnosis with it, and after that those that
/// are kept for the incidents.
pub fn compared_with(conn: &JournalRead<'_>, observation_id: &str, most: u32) -> Result<Vec<String>> {
    let input = format!("{}{observation_id}", super::steps::INPUT_OWNER);
    let kept = capture_journal::pins::targets(conn, &input, Some(observation_id), most)?;
    if !kept.is_empty() {
        return Ok(kept);
    }
    let number: Option<i64> = conn
        .db()
        .query_row("SELECT number FROM diagnostic_later_reads WHERE observation_id=?1", [observation_id], |row| {
            row.get(0)
        })
        .optional()
        .map_err(failed_here!())?;
    let kept =
        number.map(|number| capture_journal::pins::targets(conn, &read_owner(number), Some(observation_id), most));
    kept.transpose().map(Option::unwrap_or_default)
}

/// Counters come every few minutes, and what they say is about the minutes before them. So the incidents to which nothing
/// had happened for an hour when they came aren't compared with them.
pub fn pass_by_older(tx: &CaptureTx<'_>, read: &LaterRead) -> Result<()> {
    tx.db()
        .execute(
            "UPDATE diagnostic_cases SET compared=?2 WHERE controller_key=?1 AND compared<?2 AND changed_at<(
               SELECT added_at-?3 FROM diagnostic_later_reads WHERE number=?2)",
            params![read.controller_key, read.number, ANSWERED_WITHIN_MS],
        )
        .map(drop)
        .map_err(failed_here!())
}

/// The oldest read that an answered incident wasn't compared with yet, of a database that isn't `resting`. Its own
/// diagnosis comes first.
pub fn next_later_read(
    conn: &JournalRead<'_>,
    controller_version: u32,
    resting: &[String],
) -> Result<Option<LaterRead>> {
    let is_answered = answers::is_kept_for("c");
    let query = format!(
        "SELECT r.number,r.observation_id,r.controller_key,i.connection FROM diagnostic_later_reads r
         JOIN diagnostic_inputs i ON i.observation_id=r.observation_id
         WHERE i.acknowledged=1 AND i.controller_version=?1
           AND i.connection NOT IN (SELECT value FROM json_each(?2)) AND EXISTS(
           SELECT 1 FROM diagnostic_cases c
           WHERE c.controller_key=r.controller_key AND c.compared<r.number AND {is_answered})
         ORDER BY r.number LIMIT 1"
    );
    let next: Option<(i64, String, String, String)> = conn
        .db()
        .query_row(&query, params![controller_version, encode(&resting)?], |row| row.try_into())
        .optional()
        .map_err(failed_here!())?;
    let Some((number, observation_id, controller_key, connection)) = next else { return Ok(None) };
    let before = capture_journal::pins::targets(conn, &read_owner(number), Some(&observation_id), 1)?;
    Ok(Some(LaterRead { number, observation_id, controller_key, connection, is_compared: !before.is_empty() }))
}

/// The incidents that the newest answer is about go first, because somebody may still look at them.
pub fn cases_to_compare<A: DeserializeOwned, E: DeserializeOwned>(
    conn: &JournalRead<'_>,
    read: &LaterRead,
    limit: u32,
) -> Result<Vec<WaitingCase<A, E>>> {
    let is_answered = answers::is_kept_for("c");
    let query = format!(
        "SELECT c.incident,c.episode FROM diagnostic_cases c
         WHERE c.controller_key=?1 AND c.compared<?2 AND {is_answered}
         ORDER BY c.changed_at DESC,c.incident LIMIT ?3"
    );
    let mut query = conn.db().prepare(&query).map_err(failed_here!())?;
    let rows = query
        .query_map(params![read.controller_key, read.number, limit], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })
        .map_err(failed_here!())?;
    rows.map(|row| {
        let (incident, episode) = row.map_err(failed_here!())?;
        let Some(LastAnswer::Kept(answer)) = answers::read(conn, &incident)? else {
            return Err(locate_error!(integrity()));
        };
        let over = episode.as_deref().map(capture_journal::decode).transpose()?;
        Ok(WaitingCase { answer: capture_journal::decode(&answer)?, over })
    })
    .collect()
}

pub fn compared<'a>(
    tx: &CaptureTx<'_>,
    read: &LaterRead,
    incidents: impl IntoIterator<Item = &'a str>,
    now: &UtcInstant,
) -> Result<()> {
    for incident in incidents {
        tx.db()
            .execute(
                "UPDATE diagnostic_cases SET compared=max(compared,?2) WHERE incident=?1",
                params![incident, read.number],
            )
            .map_err(failed_here!())?;
    }
    tidy(tx, now)
}

/// Its rows can't be read any more or nothing can be made of them, so it says nothing.
pub fn discard_later_read(tx: &CaptureTx<'_>, observation_id: &str) -> Result<()> {
    release_reads(tx, "DELETE FROM diagnostic_later_reads WHERE observation_id=?1 RETURNING number", [observation_id])
}

/// The queue needs the room of the captures. The next read of each database says as much, only later.
pub(super) fn release_later_reads(tx: &CaptureTx<'_>) -> Result<()> {
    release_reads(tx, "DELETE FROM diagnostic_later_reads RETURNING number", [])
}

/// What is too old goes, and so does what doesn't fit. Incidents that are over go before those that aren't.
fn tidy(tx: &CaptureTx<'_>, now: &UtcInstant) -> Result<()> {
    let kept_since = millis(now).saturating_sub(KEPT_MS);
    tx.db()
        .execute("DELETE FROM diagnostic_cases WHERE episode IS NOT NULL AND changed_at<?1", [kept_since])
        .map_err(failed_here!())?;
    tx.db()
        .execute(
            "DELETE FROM diagnostic_cases WHERE incident IN(
               SELECT incident FROM(
                 SELECT incident,row_number() OVER newest AS place,
                   sum(coalesce(octet_length(episode),0)) OVER newest AS used
                 FROM diagnostic_cases
                 WINDOW newest AS(ORDER BY episode IS NOT NULL,changed_at DESC,incident ROWS UNBOUNDED PRECEDING))
               WHERE place>?1 OR used>?2)",
            params![MAX_CASES, MAX_CASES_BYTES],
        )
        .map_err(failed_here!())?;
    let answered_since = millis(now).saturating_sub(ANSWERED_WITHIN_MS);
    let is_answered = answers::is_kept_for("c");
    let compared_or_too_old = format!(
        "DELETE FROM diagnostic_later_reads WHERE added_at<?1 OR(
           number<(SELECT max(number) FROM diagnostic_later_reads newer
                   WHERE newer.controller_key=diagnostic_later_reads.controller_key)
           AND NOT EXISTS(SELECT 1 FROM diagnostic_cases c
             WHERE c.controller_key=diagnostic_later_reads.controller_key AND c.compared<diagnostic_later_reads.number
               AND({is_answered} OR c.changed_at>=?2)))
         RETURNING number"
    );
    release_reads(tx, &compared_or_too_old, [kept_since, answered_since])
}

fn release_reads(tx: &CaptureTx<'_>, delete: &str, parameters: impl rusqlite::Params) -> Result<()> {
    let mut query = tx.db().prepare(delete).map_err(failed_here!())?;
    let numbers: Vec<i64> =
        query.query_map(parameters, |row| row.get(0)).and_then(Iterator::collect).map_err(failed_here!())?;
    numbers.into_iter().try_for_each(|number| capture_journal::unpin_owner(tx, &read_owner(number)))
}

fn open_cases(conn: &JournalRead<'_>, controller_key: &str) -> Result<Vec<String>> {
    let mut query = conn
        .db()
        .prepare("SELECT incident FROM diagnostic_cases WHERE controller_key=?1 AND episode IS NULL")
        .map_err(failed_here!())?;
    query.query_map([controller_key], |row| row.get(0)).and_then(Iterator::collect).map_err(failed_here!())
}

fn forget(tx: &CaptureTx<'_>, incident: &str) -> Result<()> {
    tx.db().execute("DELETE FROM diagnostic_cases WHERE incident=?1", [incident]).map(drop).map_err(failed_here!())
}

fn millis(at: &UtcInstant) -> i64 {
    at.datetime().timestamp_millis()
}

fn number(revision: EpisodeRevision) -> Result<i64> {
    i64::try_from(revision.get()).map_err(|_| locate_error!(integrity()))
}

fn read_owner(number: i64) -> String {
    format!("{READ_OWNER}{number}")
}

#[cfg(test)]
mod tests;
