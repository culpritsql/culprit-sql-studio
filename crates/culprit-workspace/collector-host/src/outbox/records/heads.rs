//! The captures that later analyses read beside their own: the newest few of each kind, for each database on its own.
//! The sealed capture stays the authority. An entry here is a hint, and holds its capture in the queue.
use super::{registration::MAX_SYNTHESIS_RETAINED_KINDS, repository as capture_journal, *};
use crate::outbox::room::{QueueRoom, Space};
use culprit_protocol::{DiagnosticCaptureRef, OutboxLimits};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// `synthesis_dropped_heads` names each kind whose newest entry had to go for room, until the next one is retained.
pub(crate) const SCHEMA: &str = "
CREATE TABLE synthesis_context_heads(head_key TEXT PRIMARY KEY,scope_key TEXT NOT NULL,family_key TEXT NOT NULL,observation_id TEXT NOT NULL,capture_json TEXT NOT NULL,source_json TEXT NOT NULL,collected_from TEXT NOT NULL,collected_until TEXT NOT NULL,epoch INTEGER NOT NULL,sequence INTEGER NOT NULL,bytes INTEGER NOT NULL CHECK(bytes>=0),goes_first INTEGER NOT NULL CHECK(goes_first IN (0,1)));
CREATE INDEX synthesis_head_scope ON synthesis_context_heads(scope_key,family_key,epoch DESC,sequence DESC);
CREATE INDEX synthesis_head_bytes ON synthesis_context_heads(bytes);
CREATE INDEX synthesis_head_capture ON synthesis_context_heads(observation_id);
CREATE TABLE synthesis_dropped_heads(scope_key TEXT NOT NULL,family_key TEXT NOT NULL,connection TEXT NOT NULL,dropped_ms INTEGER NOT NULL,PRIMARY KEY(scope_key,family_key));
";

/// All entries together hold at most this part of what the queue may hold, in captures and in bytes.
const QUEUE_SHARE: u32 = 4;
/// Without a new entry for so long, nobody collects this database any more, or it goes by a new identity.
const ABANDONED_AFTER_MS: i64 = 2 * 24 * 60 * 60 * 1000;
/// Whatever is still collected has dropped its newest entry again by then.
const DROP_REMEMBERED_MS: i64 = 7 * 24 * 60 * 60 * 1000;

pub struct ContextHead {
    pub capture: DiagnosticCaptureRef,
    pub source: String,
    pub from: String,
    pub until: String,
    pub family: String,
    /// It is large and few analyses read it, so it makes room for all others.
    pub goes_first: bool,
}

/// What an entry costs, and what decides whether it goes first.
struct Held {
    key: String,
    scope: String,
    family: String,
    position: (i64, i64),
    bytes: u64,
    capture: capture_journal::HeldCapture,
    goes_first: bool,
    is_newest: bool,
    is_abandoned: bool,
}

fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
fn pin_owner(key: &str) -> String {
    format!("synthesis:context-head:{key}")
}
fn allowance(limits: &OutboxLimits) -> Space {
    Space { captures: limits.max_captures.div_ceil(QUEUE_SHARE), bytes: limits.max_bytes / u64::from(QUEUE_SHARE) }
}

/// Keeps the newest `versions` of this kind. No database can push out what another one keeps, and no kind the only
/// entry of a kind that is collected less often.
pub fn retain(tx: &CaptureTx<'_>, head: ContextHead, scope: &str, versions: u32) -> Result<()> {
    let ContextHead { capture, source, from, until, family, goes_first } = head;
    let original = &capture;
    let revision = original.capture.revision.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    let epoch = revision.owner_epoch.parse::<i64>().map_err(|_| locate_error!(integrity()))?;
    let sequence = revision.sequence.parse::<i64>().map_err(|_| locate_error!(integrity()))?;
    let key = original.key()?;
    tx.db()
        .execute(
            "INSERT OR IGNORE INTO synthesis_context_heads VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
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
                goes_first
            ],
        )
        .map_err(failed_here!())?;
    capture_journal::pin(tx, &pin_owner(&key), &original.capture.observation_id)?;
    tx.db()
        .execute("DELETE FROM synthesis_dropped_heads WHERE scope_key=?1 AND family_key=?2", [scope, &family])
        .map_err(failed_here!())?;
    keep_newest(tx, scope, &family, versions)?;
    keep_newest_kinds(tx, scope)?;
    let allowed = allowance(&capture_journal::limits(tx)?);
    let used = used(tx)?;
    if used.fits_in(allowed) {
        return Ok(());
    }
    let (held, now) = load(tx)?;
    drop_for_room(tx, &to_release(held, |freed| used.without(freed).fits_in(allowed)), now)
}

fn keep_newest(tx: &CaptureTx<'_>, scope: &str, family: &str, versions: u32) -> Result<()> {
    let older = "SELECT head_key FROM synthesis_context_heads WHERE scope_key=?1 AND family_key=?2
                 ORDER BY epoch DESC,sequence DESC LIMIT -1 OFFSET ?3";
    for key in keys(tx, older, params![scope, family, versions])? {
        remove_key(tx, &key)?;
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
    let mut query = conn
        .db()
        .prepare(
            "SELECT observation_id,head_key,scope_key,family_key,epoch,sequence,bytes,goes_first FROM synthesis_context_heads
             ORDER BY epoch DESC,sequence DESC",
        )
        .map_err(failed_here!())?;
    let mut rows = query.query([]).map_err(failed_here!())?;
    let mut held = Vec::new();
    while let Some(row) = rows.next().map_err(failed_here!())? {
        let capture = capture_journal::held_capture(conn, &row.get::<_, String>(0).map_err(failed_here!())?)?;
        held.push(Held {
            key: row.get(1).map_err(failed_here!())?,
            scope: row.get(2).map_err(failed_here!())?,
            family: row.get(3).map_err(failed_here!())?,
            position: (row.get(4).map_err(failed_here!())?, row.get(5).map_err(failed_here!())?),
            bytes: capture_journal::bytes_from_sql(row.get(6).map_err(failed_here!())?)?,
            capture,
            goes_first: row.get(7).map_err(failed_here!())?,
            is_newest: false,
            is_abandoned: false,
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

/// Whatever is marked for it goes first, then older versions, then what nobody collects any more. After that every entry is the only one of its kind, so
/// the largest one goes from the database that holds the most. That costs the fewest kinds, and no database loses one
/// to another that holds more.
fn next_to_release(held: &[Held]) -> Option<usize> {
    let oldest = |goes: fn(&Held) -> bool| {
        let going = held.iter().enumerate().filter(|(_, entry)| goes(entry));
        going.min_by_key(|(_, entry)| entry.position).map(|(index, _)| index)
    };
    let spare = oldest(|entry| entry.goes_first).or_else(|| oldest(|entry| !entry.is_newest));
    spare.or_else(|| oldest(|entry| entry.is_abandoned)).or_else(|| {
        let mut holds = BTreeMap::<&str, u64>::new();
        for entry in held {
            *holds.entry(&entry.scope).or_default() += entry.bytes;
        }
        let largest = |entry: &Held| (holds[entry.scope.as_str()], entry.bytes, Reverse(entry.position));
        held.iter().enumerate().max_by_key(|(_, entry)| largest(entry)).map(|(index, _)| index)
    })
}

fn drop_for_room(tx: &CaptureTx<'_>, released: &[Held], now: i64) -> Result<()> {
    for entry in released {
        remove_key(tx, &entry.key)?;
    }
    for entry in released {
        tx.db()
            .execute(
                "INSERT INTO synthesis_dropped_heads SELECT ?1,?2,?3,?4
                 WHERE NOT EXISTS(SELECT 1 FROM synthesis_context_heads WHERE scope_key=?1 AND family_key=?2)
                 ON CONFLICT(scope_key,family_key) DO UPDATE SET connection=excluded.connection,dropped_ms=excluded.dropped_ms",
                params![entry.scope, entry.family, entry.capture.connection, now],
            )
            .map_err(failed_here!())?;
    }
    tx.db()
        .execute("DELETE FROM synthesis_dropped_heads WHERE dropped_ms<?1", [now.saturating_sub(DROP_REMEMBERED_MS)])
        .map_err(failed_here!())?;
    Ok(())
}

/// The kinds of this scope that have no entry because the queue needed the room.
pub fn dropped(conn: &JournalRead<'_>, scope: &str) -> Result<Vec<String>> {
    keys(conn, "SELECT family_key FROM synthesis_dropped_heads WHERE scope_key=?1 ORDER BY family_key", [scope])
}

/// How many kinds of each connection have no entry because the queue needed the room.
pub(crate) fn dropped_for_each_connection(conn: &JournalRead<'_>) -> Result<BTreeMap<String, u32>> {
    let mut query = conn
        .db()
        .prepare("SELECT connection,count(*) FROM synthesis_dropped_heads GROUP BY connection")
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
pub fn select(conn: &JournalRead<'_>, scope: &str) -> Result<Vec<ContextHead>> {
    let mut query = conn.db().prepare("SELECT capture_json,source_json,collected_from,collected_until,family_key,goes_first FROM synthesis_context_heads WHERE scope_key=?1 ORDER BY epoch DESC,sequence DESC").map_err(failed_here!())?;
    let rows = query
        .query_map([scope], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, bool>(5)?,
            ))
        })
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(failed_here!())?;
    rows.into_iter()
        .map(|(capture, source, from, until, family, goes_first)| {
            Ok(ContextHead { capture: capture_journal::decode(&capture)?, source, from, until, family, goes_first })
        })
        .collect()
}

pub fn charged_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    let bytes: i64 = conn.db().query_row("SELECT (SELECT coalesce(sum(length(CAST(head_key AS BLOB))+length(CAST(scope_key AS BLOB))+length(CAST(family_key AS BLOB))+length(CAST(observation_id AS BLOB))+length(CAST(capture_json AS BLOB))+length(CAST(source_json AS BLOB))+length(CAST(collected_from AS BLOB))+length(CAST(collected_until AS BLOB))+136),0) FROM synthesis_context_heads)+(SELECT coalesce(sum(length(CAST(scope_key AS BLOB))+length(CAST(family_key AS BLOB))+length(CAST(connection AS BLOB))+64),0) FROM synthesis_dropped_heads)",[],|row|row.get(0)).map_err(failed_here!())?;
    capture_journal::bytes_from_sql(bytes)
}

#[cfg(test)]
mod tests;
