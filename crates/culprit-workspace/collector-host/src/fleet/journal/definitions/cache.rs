//! Bounded, disposable copies of redacted definitions. A corrupt or evicted entry
//! is a cache miss. The verified captures and work queue have separate lifetimes.
use super::{BodyRead, BodyVersion, Connection, DefinitionBody, Result, capture_digest, failed, params};
use rusqlite::OptionalExtension;

const MAX_CACHE_BYTES: u32 = 256 * 1024 * 1024;
const MAX_ENTRIES: u32 = 100_000;
const MAX_BODY_BYTES: u32 = 16 * 1024 * 1024;
const EVICTION_BATCH: u32 = 32;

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
    let mut result = Vec::with_capacity(versions.len());
    {
        let mut read = tx
            .prepare_cached(
                "SELECT body,checksum FROM definition_cache WHERE scope=?1 AND revision=?2 AND length(body)<=?3",
            )
            .map_err(failed)?;
        let mut touch = tx
            .prepare_cached("UPDATE definition_cache SET last_used=unixepoch() WHERE scope=?1 AND revision=?2")
            .map_err(failed)?;
        for key in versions {
            let entry = read
                .query_row(params![scope, key.digest, MAX_BODY_BYTES], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?))
                })
                .optional()
                .map_err(failed)?;
            let Some((bytes, checksum)) = entry else {
                result.push(None);
                continue;
            };
            let value = serde_json::from_slice::<DefinitionBody>(&bytes).ok().filter(|v| v.matches(key));
            if let Some(body) = value
                && checksum == capture_digest(&(scope, key, &body))?
            {
                touch.execute(params![scope, key.digest]).map_err(failed)?;
                result.push(Some(body));
            } else {
                tx.execute("DELETE FROM definition_cache WHERE scope=?1 AND revision=?2", params![scope, key.digest])
                    .map_err(failed)?;
                result.push(None);
            }
        }
    }
    tx.commit().map_err(failed)?;
    Ok(result)
}

pub(super) fn store(db: &rusqlite::Transaction<'_>, scope: &str, results: Vec<BodyRead>) -> Result<()> {
    let mut remove =
        db.prepare_cached("DELETE FROM definition_cache WHERE scope=?1 AND revision=?2").map_err(failed)?;
    let mut insert =
        db.prepare_cached("INSERT INTO definition_cache VALUES(?1,?2,?3,?4,unixepoch())").map_err(failed)?;
    for result in results {
        remove.execute(params![scope, result.requested.digest]).map_err(failed)?;
        if let Some(observation) = result.observed {
            let key = observation.version;
            if key != result.requested {
                remove.execute(params![scope, key.digest]).map_err(failed)?;
            }
            let body = observation.body;
            let bytes = serde_json::to_vec(&body).map_err(|_| super::state_failed())?;
            if bytes.len() > MAX_BODY_BYTES as usize {
                continue;
            }
            let checksum = capture_digest(&(scope, &key, &body))?;
            insert.execute(params![scope, key.digest, bytes, checksum]).map_err(failed)?;
        }
    }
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
