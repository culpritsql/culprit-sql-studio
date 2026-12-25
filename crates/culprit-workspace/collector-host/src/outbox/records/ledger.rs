//! Numbers of earlier hours and days. What counts, and what goes first when the room is used up, is decided by the
//! caller. Every page is written in the transaction of the result that it comes from.
use super::*;
use culprit_model::{
    cause::CauseSubject,
    ledger::{DayPage, HourPage, UtcDay, UtcHour},
    workload::family::FollowedAs,
};
use culprit_protocol::OutboxLimits;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

mod pages;

use pages::Place;

/// For one database or shared resource.
const SCOPE_BYTES: u64 = 2 * 1024 * 1024;
/// For all of them together. The rest of the journal belongs to what isn't delivered yet.
const ALL_BYTES: u64 = 256 * 1024 * 1024;
const PART_OF_JOURNAL: u64 = 4;

/// For each row, what SQLite needs beside its columns.
const ROW_BYTES: i64 = 32;

/// How much each scope may use. With many of them, each gets an equal part.
pub fn room(scopes: u64, journal: &OutboxLimits) -> u64 {
    (ALL_BYTES.min(journal.max_bytes / PART_OF_JOURNAL) / scopes.max(1)).min(SCOPE_BYTES)
}

pub struct SavedHour {
    pub hour: UtcHour,
    pub source: String,
    pub subjects: usize,
}

pub fn hours(conn: &JournalRead<'_>, scope: &str, hours: Range<UtcHour>) -> Result<Vec<HourPage>> {
    let query = "SELECT source,at,page,plans FROM ledger_hours WHERE scope=?1 AND at>=?2 AND at<?3";
    read(conn, query, scope, hours.start.0..hours.end.0, pages::read_hour)
}

pub fn days(conn: &JournalRead<'_>, scope: &str, days: Range<UtcDay>) -> Result<Vec<DayPage>> {
    let query = "SELECT source,at,page,NULL FROM ledger_days WHERE scope=?1 AND at>=?2 AND at<?3";
    read(conn, query, scope, days.start.0..days.end.0, pages::read_day)
}

/// Every saved hour of a scope with the number of its subjects.
pub fn saved_hours(conn: &JournalRead<'_>, scope: &str) -> Result<Vec<SavedHour>> {
    let Some(scope) = scope_number(conn, scope)? else { return Ok(Vec::new()) };
    let mut query =
        conn.db().prepare("SELECT at,source,subjects FROM ledger_hours WHERE scope=?1").map_err(failed_here!())?;
    let rows = query
        .query_map([scope], |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, i64>(2)?)))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(failed_here!())?;
    rows.into_iter()
        .map(|(hour, source, subjects)| {
            let subjects = usize::try_from(subjects).map_err(|_| locate_error!(integrity()))?;
            Ok(SavedHour { hour: UtcHour(hour), source, subjects })
        })
        .collect()
}

pub fn save_hour(tx: &CaptureTx<'_>, page: &HourPage) -> Result<()> {
    let scope = add_scope(tx, &page.scope)?;
    let bytes = pages::write_hour(page, |subject| subject_number(tx, scope, subject))?;
    let subjects = page.entries.keys().map(|key| &key.subject).collect::<BTreeSet<_>>().len();
    tx.db()
        .execute(
            "INSERT OR REPLACE INTO ledger_hours(scope,at,source,subjects,page,plans) VALUES(?1,?2,?3,?4,?5,?6)",
            params![scope, page.hour.0, page.source, subjects as i64, bytes, pages::write_plans(&page.plans)],
        )
        .map_err(failed_here!())?;
    count_bytes(tx, scope)
}

/// The numbers of these hours stay.
pub fn forget_plans_before(tx: &CaptureTx<'_>, scope: &str, hour: UtcHour) -> Result<()> {
    let Some(scope) = scope_number(tx, scope)? else { return Ok(()) };
    tx.db()
        .execute(
            "UPDATE ledger_hours SET plans=NULL WHERE scope=?1 AND at<?2 AND plans IS NOT NULL",
            params![scope, hour.0],
        )
        .map_err(failed_here!())?;
    count_bytes(tx, scope)
}

pub fn remove_hour(tx: &CaptureTx<'_>, scope: &str, source: &str, hour: UtcHour) -> Result<()> {
    remove_hours(tx, scope, source, hour..UtcHour(hour.0 + 1))
}

/// The day takes the place of its hours.
pub fn close_day(tx: &CaptureTx<'_>, page: &DayPage) -> Result<()> {
    let scope = add_scope(tx, &page.scope)?;
    let bytes = pages::write_day(page, |subject| subject_number(tx, scope, subject))?;
    tx.db()
        .execute(
            "INSERT OR REPLACE INTO ledger_days(scope,at,source,page) VALUES(?1,?2,?3,?4)",
            params![scope, page.day.0, page.source, bytes],
        )
        .map_err(failed_here!())?;
    remove_hours(tx, &page.scope, &page.source, UtcHour(page.day.0 * 24)..UtcHour((page.day.0 + 1) * 24))
}

pub fn oldest_day(conn: &JournalRead<'_>, scope: &str) -> Result<Option<UtcDay>> {
    let Some(scope) = scope_number(conn, scope)? else { return Ok(None) };
    let oldest: Option<i64> = conn
        .db()
        .query_row("SELECT min(at) FROM ledger_days WHERE scope=?1", [scope], |row| row.get(0))
        .map_err(failed_here!())?;
    Ok(oldest.map(UtcDay))
}

/// Removes the days before this one and every subject that no page names any more.
pub fn forget_before(tx: &CaptureTx<'_>, scope: &str, day: UtcDay) -> Result<()> {
    let Some(number) = scope_number(tx, scope)? else { return Ok(()) };
    tx.db()
        .execute("DELETE FROM ledger_days WHERE scope=?1 AND at<?2", params![number, day.0])
        .map_err(failed_here!())?;
    let hours = hours(tx, scope, UtcHour(i64::MIN)..UtcHour(i64::MAX))?;
    let days = days(tx, scope, UtcDay(i64::MIN)..UtcDay(i64::MAX))?;
    let keys = hours.iter().flat_map(|page| page.entries.keys());
    let mut named: BTreeSet<_> = keys
        .chain(days.iter().flat_map(|page| page.entries.keys()))
        .flat_map(|key| std::iter::once(&key.subject).chain(&key.by).cloned())
        .collect();
    let followed = hours.iter().map(|page| &page.followed).chain(days.iter().map(|page| &page.followed));
    for (id, followed) in followed.flatten() {
        let goes_on_as = match followed {
            FollowedAs::Statement { id } => Some(id),
            FollowedAs::OneOfSeveral => None,
        };
        named.extend([id].into_iter().chain(goes_on_as).map(|id| CauseSubject::Statement { id: id.clone() }));
    }
    for (subject, saved) in subjects(tx, number)? {
        if !named.contains(&saved) {
            tx.db()
                .execute("DELETE FROM ledger_subjects WHERE scope=?1 AND number=?2", params![number, subject as i64])
                .map_err(failed_here!())?;
        }
    }
    count_bytes(tx, number)
}

/// Removes every scope of which nothing is left from this day on, such as a database that is gone.
pub fn forget_scopes_before(tx: &CaptureTx<'_>, day: UtcDay) -> Result<()> {
    const ACTIVE: &str =
        "(SELECT scope FROM ledger_hours WHERE at>=?1*24 UNION SELECT scope FROM ledger_days WHERE at>=?1)";
    let tables = [("ledger_hours", "scope"), ("ledger_days", "scope"), ("ledger_subjects", "scope")];
    // The pages say which scopes are active, so nothing is removed from them before every scope is known.
    let gone: Vec<i64> = {
        let query = format!("SELECT number FROM ledger_scopes WHERE number NOT IN {ACTIVE}");
        let mut query = tx.db().prepare(&query).map_err(failed_here!())?;
        let rows = query.query_map([day.0], |row| row.get(0)).map_err(failed_here!())?;
        rows.collect::<rusqlite::Result<_>>().map_err(failed_here!())?
    };
    for number in gone {
        for (table, column) in tables.into_iter().chain([("ledger_scopes", "number")]) {
            tx.db().execute(&format!("DELETE FROM {table} WHERE {column}=?1"), [number]).map_err(failed_here!())?;
        }
    }
    Ok(())
}

/// What the pages and the dictionary of one scope use.
pub fn scope_bytes(conn: &JournalRead<'_>, scope: &str) -> Result<u64> {
    let bytes: Option<i64> = conn
        .db()
        .query_row("SELECT bytes FROM ledger_scopes WHERE scope=?1", [scope], |row| row.get(0))
        .optional()
        .map_err(failed_here!())?;
    repository::bytes_from_sql(bytes.unwrap_or(0))
}

/// Each change counts its own scope again, so that a transaction about something else doesn't read all pages.
fn count_bytes(tx: &CaptureTx<'_>, scope: i64) -> Result<()> {
    tx.db()
        .execute(
            "UPDATE ledger_scopes SET bytes=octet_length(scope)+?2
                +(SELECT coalesce(sum(length(page)+coalesce(length(plans),0)+octet_length(source)+?2),0)
                  FROM ledger_hours WHERE scope=?1)
                +(SELECT coalesce(sum(length(page)+octet_length(source)+?2),0) FROM ledger_days WHERE scope=?1)
                +(SELECT coalesce(sum(octet_length(subject)+?2),0)
                  FROM ledger_subjects WHERE scope=?1)
             WHERE number=?1",
            params![scope, ROW_BYTES],
        )
        .map_err(failed_here!())?;
    Ok(())
}

pub fn scope_names(conn: &JournalRead<'_>) -> Result<Vec<String>> {
    let mut query = conn.db().prepare("SELECT scope FROM ledger_scopes ORDER BY scope").map_err(failed_here!())?;
    let names = query.query_map([], |row| row.get(0)).map_err(failed_here!())?;
    names.collect::<rusqlite::Result<_>>().map_err(failed_here!())
}

/// How many databases and shared resources have pages.
pub fn scopes(conn: &JournalRead<'_>) -> Result<u64> {
    let count: i64 =
        conn.db().query_row("SELECT count(*) FROM ledger_scopes", [], |row| row.get(0)).map_err(failed_here!())?;
    u64::try_from(count).map_err(|_| locate_error!(integrity()))
}

pub fn charged_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    let bytes: i64 = conn
        .db()
        .query_row("SELECT coalesce(sum(bytes),0) FROM ledger_scopes", [], |row| row.get(0))
        .map_err(failed_here!())?;
    repository::bytes_from_sql(bytes)
}

fn remove_hours(tx: &CaptureTx<'_>, scope: &str, source: &str, hours: Range<UtcHour>) -> Result<()> {
    let Some(scope) = scope_number(tx, scope)? else { return Ok(()) };
    tx.db()
        .execute(
            "DELETE FROM ledger_hours WHERE scope=?1 AND source=?2 AND at>=?3 AND at<?4",
            params![scope, source, hours.start.0, hours.end.0],
        )
        .map_err(failed_here!())?;
    count_bytes(tx, scope)
}

fn read<Page>(
    conn: &JournalRead<'_>,
    query: &str,
    scope: &str,
    at: Range<i64>,
    decode: impl Fn(Place, &[u8], &BTreeMap<u64, CauseSubject>) -> Result<Page>,
) -> Result<Vec<Page>> {
    let Some(number) = scope_number(conn, scope)? else { return Ok(Vec::new()) };
    let subjects = subjects(conn, number)?;
    let mut query = conn.db().prepare(query).map_err(failed_here!())?;
    let mut rows = query.query(params![number, at.start, at.end]).map_err(failed_here!())?;
    let mut pages = Vec::new();
    while let Some(row) = rows.next().map_err(failed_here!())? {
        let source = row.get(0).map_err(failed_here!())?;
        let at = row.get(1).map_err(failed_here!())?;
        let saved: Vec<u8> = row.get(2).map_err(failed_here!())?;
        let plans = row.get(3).map_err(failed_here!())?;
        pages.push(decode(Place { scope: scope.into(), source, at, plans }, &saved, &subjects)?);
    }
    Ok(pages)
}

fn scope_number(conn: &JournalRead<'_>, scope: &str) -> Result<Option<i64>> {
    conn.db()
        .query_row("SELECT number FROM ledger_scopes WHERE scope=?1", [scope], |row| row.get(0))
        .optional()
        .map_err(failed_here!())
}

fn add_scope(tx: &CaptureTx<'_>, scope: &str) -> Result<i64> {
    tx.db().execute("INSERT OR IGNORE INTO ledger_scopes(scope) VALUES(?1)", [scope]).map_err(failed_here!())?;
    scope_number(tx, scope)?.ok_or_else(|| locate_error!(integrity()))
}

fn subjects(conn: &JournalRead<'_>, scope: i64) -> Result<BTreeMap<u64, CauseSubject>> {
    let mut query =
        conn.db().prepare("SELECT number,subject FROM ledger_subjects WHERE scope=?1").map_err(failed_here!())?;
    let rows = query
        .query_map([scope], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(failed_here!())?;
    rows.into_iter()
        .map(|(number, subject)| {
            let number = u64::try_from(number).map_err(|_| locate_error!(integrity()))?;
            Ok((number, repository::decode(&subject)?))
        })
        .collect()
}

/// A number stays with its subject for as long as a page names it.
fn subject_number(tx: &CaptureTx<'_>, scope: i64, subject: &CauseSubject) -> Result<u64> {
    let subject = repository::encode(subject)?;
    tx.db()
        .execute(
            "INSERT OR IGNORE INTO ledger_subjects(scope,number,subject)
             SELECT ?1,coalesce(max(number)+1,0),?2 FROM ledger_subjects WHERE scope=?1",
            params![scope, subject],
        )
        .map_err(failed_here!())?;
    let number: i64 = tx
        .db()
        .query_row("SELECT number FROM ledger_subjects WHERE scope=?1 AND subject=?2", params![scope, subject], |row| {
            row.get(0)
        })
        .map_err(failed_here!())?;
    u64::try_from(number).map_err(|_| locate_error!(integrity()))
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE ledger_scopes(number INTEGER PRIMARY KEY,scope TEXT NOT NULL UNIQUE,bytes INTEGER NOT NULL DEFAULT 0 CHECK(bytes>=0));
CREATE TABLE ledger_subjects(scope INTEGER NOT NULL,number INTEGER NOT NULL CHECK(number>=0),subject TEXT NOT NULL,PRIMARY KEY(scope,number),UNIQUE(scope,subject)) WITHOUT ROWID;
CREATE TABLE ledger_hours(scope INTEGER NOT NULL,at INTEGER NOT NULL,source TEXT NOT NULL,subjects INTEGER NOT NULL CHECK(subjects>=0),page BLOB NOT NULL,plans BLOB,PRIMARY KEY(scope,at,source)) WITHOUT ROWID;
CREATE TABLE ledger_days(scope INTEGER NOT NULL,at INTEGER NOT NULL,source TEXT NOT NULL,page BLOB NOT NULL,PRIMARY KEY(scope,at,source)) WITHOUT ROWID;
";

#[cfg(test)]
mod tests;
