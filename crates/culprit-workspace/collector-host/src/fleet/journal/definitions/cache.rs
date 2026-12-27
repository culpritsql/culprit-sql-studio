//! Bounded, disposable copies of redacted definitions. A corrupt or evicted entry
//! is a cache miss. The verified captures and work queue have separate lifetimes.
use super::{BodyRead, BodyVersion, Connection, DefinitionBody, Result, capture_digest, failed, params};
use rusqlite::OptionalExtension;
use serde::{Serialize, de::DeserializeOwned};

const MAX_CACHE_BYTES: u32 = 256 * 1024 * 1024;
const MAX_ENTRIES: u32 = 100_000;
const MAX_BODY_BYTES: u32 = 16 * 1024 * 1024;
const EVICTION_BATCH: u32 = 32;
/// An entry that is used all the time is marked once an hour, so asking for it writes nothing.
const USED_SECONDS: u32 = 60 * 60;

#[cfg(test)]
mod tests;

pub(super) fn install(db: &Connection) -> Result<()> {
    db.execute_batch("
        CREATE TABLE definition_cache(
            scope TEXT NOT NULL, revision TEXT NOT NULL, body BLOB NOT NULL,
            checksum TEXT NOT NULL, last_used INTEGER NOT NULL,
            PRIMARY KEY(scope,revision));
        CREATE INDEX oldest_definition ON definition_cache(last_used);
        CREATE TABLE definition_cache_size(id INTEGER PRIMARY KEY CHECK(id=1), entries INTEGER NOT NULL, bytes INTEGER NOT NULL);
        INSERT INTO definition_cache_size VALUES(1,0,0);
        CREATE TRIGGER cache_insert AFTER INSERT ON definition_cache BEGIN
            UPDATE definition_cache_size SET entries=entries+1, bytes=bytes+length(new.body);
        END;
        CREATE TRIGGER cache_delete AFTER DELETE ON definition_cache BEGIN
            UPDATE definition_cache_size SET entries=entries-1, bytes=bytes-length(old.body);
        END;
    ").map_err(failed)
}

pub(super) fn lookup(db: &Connection, scope: &str, versions: &[BodyVersion]) -> Result<Vec<Option<DefinitionBody>>> {
    let tx = db.unchecked_transaction().map_err(failed)?;
    let read = |key: &BodyVersion| read(&tx, scope, &key.digest, key, |body: &DefinitionBody| body.matches(key));
    let result = versions.iter().map(read).collect::<Result<_>>()?;
    tx.commit().map_err(failed)?;
    Ok(result)
}

pub(super) fn store(db: &rusqlite::Transaction<'_>, scope: &str, results: Vec<BodyRead>) -> Result<()> {
    for result in results {
        remove(db, scope, &result.requested.digest)?;
        if let Some(observation) = result.observed {
            write(db, scope, &observation.version.digest, &observation.version, &observation.body)?;
        }
    }
    evict(db, MAX_CACHE_BYTES, MAX_ENTRIES)
}

/// An entry that isn't the one it was stored as is dropped.
pub(in crate::fleet::journal) fn read<Key: Serialize, Value: Serialize + DeserializeOwned>(
    db: &Connection,
    scope: &str,
    revision: &str,
    key: &Key,
    fits: impl Fn(&Value) -> bool,
) -> Result<Option<Value>> {
    let entry = db
        .prepare_cached(
            "SELECT body,checksum FROM definition_cache WHERE scope=?1 AND revision=?2 AND length(body)<=?3",
        )
        .map_err(failed)?
        .query_row(params![scope, revision, MAX_BODY_BYTES], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?))
        })
        .optional()
        .map_err(failed)?;
    let Some((bytes, checksum)) = entry else { return Ok(None) };
    if let Some(value) = serde_json::from_slice::<Value>(&bytes).ok().filter(|value| fits(value))
        && checksum == capture_digest(&(scope, key, &value))?
    {
        db.prepare_cached(
            "UPDATE definition_cache SET last_used=unixepoch()
             WHERE scope=?1 AND revision=?2 AND last_used<=unixepoch()-?3",
        )
        .map_err(failed)?
        .execute(params![scope, revision, USED_SECONDS])
        .map_err(failed)?;
        return Ok(Some(value));
    }
    remove(db, scope, revision)?;
    Ok(None)
}

/// Whoever writes evicts afterwards.
pub(in crate::fleet::journal) fn write<Key: Serialize, Value: Serialize>(
    db: &rusqlite::Transaction<'_>,
    scope: &str,
    revision: &str,
    key: &Key,
    value: &Value,
) -> Result<()> {
    remove(db, scope, revision)?;
    let bytes = serde_json::to_vec(value).map_err(|_| super::state_failed())?;
    if bytes.len() > MAX_BODY_BYTES as usize {
        return Ok(());
    }
    let checksum = capture_digest(&(scope, key, value))?;
    db.prepare_cached("INSERT INTO definition_cache VALUES(?1,?2,?3,?4,unixepoch())")
        .map_err(failed)?
        .execute(params![scope, revision, bytes, checksum])
        .map(drop)
        .map_err(failed)
}

fn remove(db: &Connection, scope: &str, revision: &str) -> Result<()> {
    let mut remove =
        db.prepare_cached("DELETE FROM definition_cache WHERE scope=?1 AND revision=?2").map_err(failed)?;
    remove.execute(params![scope, revision]).map(drop).map_err(failed)
}

/// Keeps the entries of this scope that somebody has asked for last.
pub(in crate::fleet::journal) fn keep_latest(db: &rusqlite::Transaction<'_>, scope: &str, most: u32) -> Result<()> {
    db.execute(
        "DELETE FROM definition_cache WHERE rowid IN (SELECT rowid FROM definition_cache WHERE scope=?1
         ORDER BY last_used DESC,rowid DESC LIMIT -1 OFFSET ?2)",
        params![scope, most],
    )
    .map_err(failed)?;
    evict(db, MAX_CACHE_BYTES, MAX_ENTRIES)
}

/// "0" follows "/", so this range is every scope of the job. Its key is a digest and contains neither.
pub(super) fn forget(db: &Connection, job: &str) -> Result<()> {
    db.execute("DELETE FROM definition_cache WHERE scope>?1||'/' AND scope<?1||'0'", [job]).map_err(failed)?;
    Ok(())
}

fn evict(db: &Connection, max_bytes: u32, max_entries: u32) -> Result<()> {
    while db
        .query_row(
            "SELECT bytes>?1 OR entries>?2 FROM definition_cache_size WHERE id=1",
            params![max_bytes, max_entries],
            |row| row.get::<_, bool>(0),
        )
        .map_err(failed)?
    {
        let removed = db.execute(
            "DELETE FROM definition_cache WHERE rowid IN (SELECT rowid FROM definition_cache ORDER BY last_used,rowid LIMIT ?1)",
            [EVICTION_BATCH],
        ).map_err(failed)?;
        if removed == 0 {
            return Err(super::state_failed());
        }
    }
    Ok(())
}
