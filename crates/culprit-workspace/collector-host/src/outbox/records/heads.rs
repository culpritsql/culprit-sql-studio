//! The captures that later analyses read beside their own: the newest few of each kind, for each database on its own.
//! The sealed capture stays the authority. An entry here is a hint, and holds its capture in the queue.
use super::{
    registration::MAX_SYNTHESIS_RETAINED_KINDS,
    repository::{self as capture_journal, selection::Position},
    *,
};
use crate::outbox::room::{QueueRoom, Space};
use culprit_protocol::{DiagnosticCaptureRef, OutboxLimits};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// `synthesis_dropped_heads` has each entry that had to go for room, as long as an analysis can miss it.
pub(crate) const SCHEMA: &str = "
CREATE TABLE synthesis_context_heads(head_key TEXT PRIMARY KEY,scope_key TEXT NOT NULL,family_key TEXT NOT NULL,observation_id TEXT NOT NULL,capture_json TEXT NOT NULL,source_json TEXT NOT NULL,collected_from TEXT NOT NULL,collected_until TEXT NOT NULL,epoch INTEGER NOT NULL,sequence INTEGER NOT NULL,bytes INTEGER NOT NULL CHECK(bytes>=0),goes_first INTEGER NOT NULL CHECK(goes_first IN (0,1)),needed INTEGER NOT NULL DEFAULT 0 CHECK(needed IN (0,1)),server_key TEXT);
CREATE INDEX synthesis_head_scope ON synthesis_context_heads(scope_key,family_key,epoch DESC,sequence DESC);
CREATE INDEX synthesis_head_bytes ON synthesis_context_heads(bytes);
CREATE INDEX synthesis_head_capture ON synthesis_context_heads(observation_id);
CREATE INDEX synthesis_head_server ON synthesis_context_heads(server_key) WHERE server_key IS NOT NULL;
CREATE TABLE synthesis_dropped_heads(scope_key TEXT NOT NULL,family_key TEXT NOT NULL,epoch INTEGER NOT NULL,sequence INTEGER NOT NULL,connection TEXT NOT NULL,dropped_ms INTEGER NOT NULL,PRIMARY KEY(scope_key,family_key,epoch,sequence));
";

/// All entries together hold at most this part of what the queue may hold, in captures and in bytes.
const QUEUE_SHARE: u32 = 4;
/// Without a new entry for so long, nobody collects this database any more, or it goes by a new identity.
const ABANDONED_AFTER_MS: i64 = 2 * 24 * 60 * 60 * 1000;
/// Whatever is still collected has dropped its newest entry again by then.
const DROP_REMEMBERED_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// So many entries of one scope stay for incidents, however old they are. If somebody reads once a minute, a diagnosis can
/// be half an hour late.
const MAX_NEEDED: usize = 32;

pub struct ContextHead {
    pub capture: DiagnosticCaptureRef,
    pub source: String,
    pub from: String,
    pub until: String,
    pub family: String,
    /// It is large and few analyses read it, so it makes room for all others.
    pub goes_first: bool,
    /// The server that counted what it holds, if an analysis of the server itself can ask for that.
    pub server: Option<String>,
}

/// How many entries of a kind stay, beside those that an incident needs.
#[derive(Clone, Copy)]
pub enum Versions {
    /// The newest ones. They serve an analysis that waits as well as the old ones would.
    Newest(u32),
    /// The newest ones, and those that an analysis which still waits compares its capture with.
    Compared(u32),
}

/// What an entry costs, and what decides whether it goes first.
struct Held {
    key: String,
    scope: String,
    family: String,
    position: Position,
    bytes: u64,
    capture: capture_journal::HeldCapture,
    goes_first: bool,
    is_newest: bool,
    is_abandoned: bool,
    is_needed: bool,
}

fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
fn position(original: &DiagnosticCaptureRef) -> Result<Position> {
    let revision = original.capture.revision.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    let number = |text: &str| text.parse::<i64>().map_err(|_| locate_error!(integrity()));
    Ok(Position { epoch: number(&revision.owner_epoch)?, sequence: number(&revision.sequence)? })
}
/// Whether the queue saved this capture after the other one.
pub fn is_newer(capture: &DiagnosticCaptureRef, than: &DiagnosticCaptureRef) -> Result<bool> {
    Ok(position(capture)? > position(than)?)
}
fn pin_owner(key: &str) -> String {
    format!("synthesis:context-head:{key}")
}
fn allowance(limits: &OutboxLimits) -> Space {
    Space { captures: limits.max_captures.div_ceil(QUEUE_SHARE), bytes: limits.max_bytes / u64::from(QUEUE_SHARE) }
}

/// Keeps this entry and as many others of its kind as `versions` says. No database can push out what another one keeps, and
/// no kind the only entry of a kind that is collected less often.
pub fn retain(tx: &CaptureTx<'_>, head: ContextHead, scope: &str, versions: Versions) -> Result<()> {
    let ContextHead { capture, source, from, until, family, goes_first, server } = head;
    let original = &capture;
    let Position { epoch, sequence } = position(original)?;
    let key = original.key()?;
    tx.db()
        .execute(
            "INSERT OR IGNORE INTO synthesis_context_heads VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,0,?13)",
            params![
                key,
                scope,
                family,
                original.capture.observation_id,
                capture_journal::encode(original)?,
                source,
                from,
                until,
                epoch,
                sequence,
                capture_journal::charge_of(tx, &original.capture.observation_id)?,
                goes_first,
                server
            ],
        )
        .map_err(failed_here!())?;
    capture_journal::pin(tx, &pin_owner(&key), &original.capture.observation_id)?;
    forget_dropped(tx, scope, &family)?;
    let (versions, waiting) = match versions {
        Versions::Newest(versions) => (versions, Vec::new()),
        Versions::Compared(versions) => (versions, waiting(tx, scope)?),
    };
    keep_newest(tx, scope, &family, versions, &waiting)?;
    keep_newest_kinds(tx, scope)?;
    let allowed = allowance(&capture_journal::limits(tx)?);
    let used = used(tx)?;
    if used.fits_in(allowed) {
        return Ok(());
    }
    let (held, now) = load(tx)?;
    drop_for_room(tx, &to_release(held, |freed| used.without(freed).fits_in(allowed)), now)
}

/// These entries stay for incidents, and no other one of this scope does any more. The limit leaves out the last ones.
pub fn keep_for_incidents(tx: &CaptureTx<'_>, scope: &str, entries: &[String]) -> Result<()> {
    let needed = &entries[..entries.len().min(MAX_NEEDED)];
    tx.db()
        .execute(
            "UPDATE synthesis_context_heads SET needed=(head_key IN (SELECT value FROM json_each(?2))) WHERE scope_key=?1",
            params![scope, capture_journal::encode(&needed)?],
        )
        .map_err(failed_here!())?;
    Ok(())
}

/// The captures whose analyses haven't chosen yet what they read, of every connection that has an entry in this scope.
fn waiting(conn: &JournalRead<'_>, scope: &str) -> Result<Vec<Position>> {
    let entries = keys(conn, "SELECT observation_id FROM synthesis_context_heads WHERE scope_key=?1", [scope])?;
    capture_journal::selection::positions_beside(conn, &queue::undecided(conn)?, &entries)
}

/// An analysis reads what was the newest when its capture was saved: of its own kind as many as it compares, of another
/// kind one. If a new entry pushed those out, a collector that is behind would only compare its last capture.
fn keep_newest(tx: &CaptureTx<'_>, scope: &str, family: &str, versions: u32, waiting: &[Position]) -> Result<()> {
    let mut query = tx
        .db()
        .prepare_cached(
            "SELECT head_key,epoch,sequence,needed FROM synthesis_context_heads WHERE scope_key=?1 AND family_key=?2
             ORDER BY epoch DESC,sequence DESC",
        )
        .map_err(failed_here!())?;
    let entries = query
        .query_map([scope, family], |row| {
            Ok((row.get(0)?, Position { epoch: row.get(1)?, sequence: row.get(2)? }, row.get(3)?))
        })
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<Vec<(String, Position, bool)>>>()
        .map_err(failed_here!())?;
    let versions = versions as usize;
    let mut is_read = entries.iter().map(|(.., is_needed)| *is_needed).collect::<Vec<_>>();
    is_read.iter_mut().take(versions).for_each(|entry| *entry = true);
    for capture in waiting {
        let newest = entries.partition_point(|(_, entry, _)| entry > capture);
        let is_its_own = entries.get(newest).is_some_and(|(_, entry, _)| entry == capture);
        is_read.iter_mut().skip(newest).take(if is_its_own { versions } else { 1 }).for_each(|entry| *entry = true);
    }
    for ((key, ..), is_read) in entries.iter().zip(is_read) {
        if !is_read {
            remove_key(tx, key)?;
        }
    }
    Ok(())
}

fn keep_newest_kinds(tx: &CaptureTx<'_>, scope: &str) -> Result<()> {
    let kinds: u32 = tx
        .db()
        .query_row(
            "SELECT count(DISTINCT family_key) FROM synthesis_context_heads WHERE scope_key=?1",
            [scope],
            |row| row.get(0),
        )
        .map_err(failed_here!())?;
    if kinds as usize <= MAX_SYNTHESIS_RETAINED_KINDS {
        return Ok(());
    }
    // Newest first, so the kinds stand in the order of their newest entries.
    let (held, now) = load(tx)?;
    let held = held.into_iter().filter(|entry| entry.scope == scope).collect::<Vec<_>>();
    let newest = held.iter().filter(|entry| entry.is_newest).map(|entry| entry.family.clone());
    let kept = newest.take(MAX_SYNTHESIS_RETAINED_KINDS).collect::<BTreeSet<_>>();
    let surplus = held.into_iter().filter(|entry| !kept.contains(&entry.family)).collect::<Vec<_>>();
    drop_for_room(tx, &surplus, now)
}

/// Call this when the queue comes near its own limits. These entries go before a new capture has to wait. One turn
/// releases no more than it can also evict, so an archive that doesn't answer costs one turn's worth at most.
pub fn make_room(tx: &CaptureTx<'_>, room: &QueueRoom, turn: u32) -> Result<()> {
    let leaving = capture_journal::leaving(tx)?;
    let enough = |freed: Space| {
        let gone = leaving.and(freed);
        gone.captures >= turn || room.is_ample_without(gone)
    };
    if enough(Space::default()) {
        return Ok(());
    }
    let (held, now) = load(tx)?;
    let held = held.into_iter().filter(|entry| entry.capture.alone).collect();
    drop_for_room(tx, &to_release(held, enough), now)
}

fn used(conn: &JournalRead<'_>) -> Result<Space> {
    let (captures, bytes) = conn
        .db()
        .query_row("SELECT count(*),coalesce(sum(bytes),0) FROM synthesis_context_heads", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .map_err(failed_here!())?;
    Ok(Space { captures, bytes: capture_journal::bytes_from_sql(bytes)? })
}

/// Every entry, the newest first, and when the newest of their captures ended.
fn load(conn: &JournalRead<'_>) -> Result<(Vec<Held>, i64)> {
    let entries = keys(conn, "SELECT DISTINCT observation_id FROM synthesis_context_heads", [])?;
    let captures = capture_journal::held_captures(conn, &entries)?;
    let mut query = conn
        .db()
        .prepare(
            "SELECT observation_id,head_key,scope_key,family_key,epoch,sequence,bytes,goes_first,needed FROM synthesis_context_heads
             ORDER BY epoch DESC,sequence DESC",
        )
        .map_err(failed_here!())?;
    let mut rows = query.query([]).map_err(failed_here!())?;
    let mut held = Vec::new();
    while let Some(row) = rows.next().map_err(failed_here!())? {
        let capture = captures.get(&row.get::<_, String>(0).map_err(failed_here!())?).cloned();
        held.push(Held {
            key: row.get(1).map_err(failed_here!())?,
            scope: row.get(2).map_err(failed_here!())?,
            family: row.get(3).map_err(failed_here!())?,
            position: Position {
                epoch: row.get(4).map_err(failed_here!())?,
                sequence: row.get(5).map_err(failed_here!())?,
            },
            bytes: capture_journal::bytes_from_sql(row.get(6).map_err(failed_here!())?)?,
            capture: capture.ok_or_else(|| locate_error!(integrity()))?,
            goes_first: row.get(7).map_err(failed_here!())?,
            is_newest: false,
            is_abandoned: false,
            is_needed: row.get(8).map_err(failed_here!())?,
        });
    }
    let mut kinds = BTreeSet::new();
    let mut last = BTreeMap::<String, i64>::new();
    for entry in &mut held {
        entry.is_newest = kinds.insert((entry.scope.clone(), entry.family.clone()));
        let last = last.entry(entry.scope.clone()).or_default();
        *last = entry.capture.collected_until_ms.max(*last);
    }
    let now = last.values().copied().max().unwrap_or_default();
    for entry in &mut held {
        entry.is_abandoned = now.saturating_sub(last[&entry.scope]) > ABANDONED_AFTER_MS;
    }
    Ok((held, now))
}

/// What goes until there is `enough` room.
fn to_release(mut held: Vec<Held>, enough: impl Fn(Space) -> bool) -> Vec<Held> {
    let (mut released, mut freed) = (Vec::new(), Space::default());
    while !enough(freed) {
        let Some(next) = next_to_release(&held) else { break };
        let entry = held.swap_remove(next);
        freed = freed.and(Space::capture(entry.bytes));
        released.push(entry);
    }
    released
}

/// Whatever is marked for it goes first, then older versions, then what nobody collects any more. After that every entry
/// is the only one of its kind, so the largest one goes from the database that holds the most. That costs the fewest kinds,
/// and no database loses one to another that holds more. What an incident needs goes last.
fn next_to_release(held: &[Held]) -> Option<usize> {
    let oldest = |goes: fn(&Held) -> bool| {
        let going = held.iter().enumerate().filter(|(_, entry)| goes(entry));
        going.min_by_key(|(_, entry)| entry.position).map(|(index, _)| index)
    };
    let spare = oldest(|entry| entry.goes_first).or_else(|| oldest(|entry| !entry.is_newest && !entry.is_needed));
    let only = || {
        let mut holds = BTreeMap::<&str, u64>::new();
        for entry in held {
            *holds.entry(&entry.scope).or_default() += entry.bytes;
        }
        let largest = |entry: &Held| (holds[entry.scope.as_str()], entry.bytes, Reverse(entry.position));
        let going = held.iter().enumerate().filter(|(_, entry)| !entry.is_needed);
        going.max_by_key(|(_, entry)| largest(entry)).map(|(index, _)| index)
    };
    spare.or_else(|| oldest(|entry| entry.is_abandoned)).or_else(only).or_else(|| oldest(|entry| entry.is_needed))
}

fn drop_for_room(tx: &CaptureTx<'_>, released: &[Held], now: i64) -> Result<()> {
    for entry in released {
        remove_key(tx, &entry.key)?;
        tx.db()
            .execute(
                "INSERT OR REPLACE INTO synthesis_dropped_heads VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    entry.scope,
                    entry.family,
                    entry.position.epoch,
                    entry.position.sequence,
                    entry.capture.connection,
                    now
                ],
            )
            .map_err(failed_here!())?;
    }
    for (scope, family) in released.iter().map(|entry| (&entry.scope, &entry.family)).collect::<BTreeSet<_>>() {
        forget_dropped(tx, scope, family)?;
    }
    tx.db()
        .execute("DELETE FROM synthesis_dropped_heads WHERE dropped_ms<?1", [now.saturating_sub(DROP_REMEMBERED_MS)])
        .map_err(failed_here!())?;
    Ok(())
}

/// A dropped entry is missed until the next one of its kind is retained, and by each capture up to that one as long as its
/// analysis waits.
fn forget_dropped(tx: &CaptureTx<'_>, scope: &str, family: &str) -> Result<()> {
    let dropped = positions(tx, "synthesis_dropped_heads", scope, family)?;
    if dropped.is_empty() {
        return Ok(());
    }
    let kept = positions(tx, "synthesis_context_heads", scope, family)?;
    let waiting = waiting(tx, scope)?;
    for gone in dropped {
        let Some(next) = kept.iter().rfind(|entry| **entry > gone) else { continue };
        if !waiting.iter().any(|capture| gone < *capture && capture <= next) {
            tx.db()
                .execute(
                    "DELETE FROM synthesis_dropped_heads WHERE scope_key=?1 AND family_key=?2 AND epoch=?3 AND sequence=?4",
                    params![scope, family, gone.epoch, gone.sequence],
                )
                .map_err(failed_here!())?;
        }
    }
    Ok(())
}

/// The newest first.
fn positions(conn: &JournalRead<'_>, table: &str, scope: &str, family: &str) -> Result<Vec<Position>> {
    let sql = format!(
        "SELECT epoch,sequence FROM {table} WHERE scope_key=?1 AND family_key=?2 ORDER BY epoch DESC,sequence DESC"
    );
    let mut query = conn.db().prepare_cached(&sql).map_err(failed_here!())?;
    query
        .query_map([scope, family], |row| Ok(Position { epoch: row.get(0)?, sequence: row.get(1)? }))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<_>>()
        .map_err(failed_here!())
}

/// The kinds that this capture can't be analysed with because the queue needed the room. The entry that it would have read
/// had to go, and none came after it until the capture was saved.
pub fn dropped(conn: &JournalRead<'_>, scope: &str, capture: &DiagnosticCaptureRef) -> Result<Vec<String>> {
    let Position { epoch, sequence } = position(capture)?;
    keys(
        conn,
        "SELECT DISTINCT family_key FROM synthesis_dropped_heads gone
         WHERE scope_key=?1 AND (epoch,sequence)<>(?2,?3) AND NOT EXISTS(
           SELECT 1 FROM synthesis_context_heads kept WHERE kept.scope_key=gone.scope_key AND kept.family_key=gone.family_key
             AND (kept.epoch,kept.sequence)>(gone.epoch,gone.sequence)
             AND ((kept.epoch,kept.sequence)<(?2,?3) OR (gone.epoch,gone.sequence)>(?2,?3)))
         ORDER BY family_key",
        params![scope, epoch, sequence],
    )
}

/// How many kinds of each connection have no entry because the queue needed the room.
pub(crate) fn dropped_for_each_connection(conn: &JournalRead<'_>) -> Result<BTreeMap<String, u32>> {
    let mut query = conn
        .db()
        .prepare(
            "SELECT connection,count(*) FROM (
               SELECT connection FROM synthesis_dropped_heads gone WHERE NOT EXISTS(
                 SELECT 1 FROM synthesis_context_heads kept WHERE kept.scope_key=gone.scope_key AND kept.family_key=gone.family_key)
               GROUP BY scope_key,family_key)
             GROUP BY connection",
        )
        .map_err(failed_here!())?;
    query
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<_>>()
        .map_err(failed_here!())
}

fn keys(conn: &JournalRead<'_>, sql: &str, parameters: impl rusqlite::Params) -> Result<Vec<String>> {
    let mut query = conn.db().prepare_cached(sql).map_err(failed_here!())?;
    query
        .query_map(parameters, |row| row.get(0))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<_>>()
        .map_err(failed_here!())
}
fn remove_key(tx: &CaptureTx<'_>, key: &str) -> Result<()> {
    capture_journal::unpin_owner(tx, &pin_owner(key))?;
    tx.db().execute("DELETE FROM synthesis_context_heads WHERE head_key=?1", [key]).map_err(failed_here!())?;
    Ok(())
}
pub fn remove(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    for key in keys(tx, "SELECT head_key FROM synthesis_context_heads WHERE observation_id=?1", [id])? {
        remove_key(tx, &key)?;
    }
    Ok(())
}

/// Every entry of one list, the newest first. Only its name is checked here.
pub fn select(conn: &JournalRead<'_>, scope: &str) -> Result<Vec<ContextHead>> {
    entries(conn, "scope_key", scope)
}

/// The same for all lists together that hold what one server counted.
pub fn of_server(conn: &JournalRead<'_>, server: &str) -> Result<Vec<ContextHead>> {
    entries(conn, "server_key", server)
}

fn entries(conn: &JournalRead<'_>, column: &'static str, key: &str) -> Result<Vec<ContextHead>> {
    let query = format!(
        "SELECT observation_id,capture_json,source_json,collected_from,collected_until,family_key,goes_first,server_key FROM synthesis_context_heads WHERE {column}=?1 ORDER BY epoch DESC,sequence DESC"
    );
    let mut query = conn.db().prepare(&query).map_err(failed_here!())?;
    let rows = query
        .query_map([key], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, bool>(6)?,
                row.get::<_, Option<String>>(7)?,
            ))
        })
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(failed_here!())?;
    rows.into_iter()
        .map(|(id, name, source, from, until, family, goes_first, server)| {
            Ok(ContextHead { capture: name_of(conn, &id, &name)?, source, from, until, family, goes_first, server })
        })
        .collect()
}

/// An entry has a copy of its capture's name. If that isn't the name any more, the queue itself still knows it, so whoever
/// reads the list can always say which capture an entry is about.
fn name_of(conn: &JournalRead<'_>, id: &str, copy: &str) -> Result<DiagnosticCaptureRef> {
    match capture_journal::decode::<DiagnosticCaptureRef>(copy) {
        Ok(name) if name.is_valid() && name.capture.observation_id == id => Ok(name),
        _ => capture_journal::selection::reference_of(conn, id),
    }
}

pub(super) const CHARGES: &[Charge] = &[
    Charge {
        name: "synthesis_context_heads",
        table: "synthesis_context_heads",
        bytes: "octet_length($.head_key)+octet_length($.scope_key)+octet_length($.family_key)
            +octet_length($.observation_id)+octet_length($.capture_json)+octet_length($.source_json)
            +octet_length($.collected_from)+octet_length($.collected_until)
            +coalesce(octet_length($.server_key),0)+136",
    },
    Charge {
        name: "synthesis_dropped_heads",
        table: "synthesis_dropped_heads",
        bytes: "octet_length($.scope_key)+octet_length($.family_key)+octet_length($.connection)+80",
    },
];

#[cfg(test)]
mod tests;
