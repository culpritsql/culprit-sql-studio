//! What the collector remembers about its own work, one value for each name. Nothing else depends on it.
use super::*;

pub(crate) const SCHEMA: &str = "CREATE TABLE service_records(name TEXT PRIMARY KEY, value_json TEXT NOT NULL);";

pub fn read(conn: &JournalRead<'_>, name: &str) -> Result<Option<String>> {
    conn.db()
        .query_row("SELECT value_json FROM service_records WHERE name=?1", [name], |row| row.get(0))
        .optional()
        .map_err(failed_here!())
}

/// A full queue takes it too: its writers keep it small, and what is wrong has to be known just then.
pub fn write(tx: &CaptureTx<'_>, name: &str, value_json: &str) -> Result<()> {
    tx.db()
        .execute("INSERT OR REPLACE INTO service_records(name,value_json) VALUES(?1,?2)", [name, value_json])
        .map_err(failed_here!())?;
    Ok(())
}

pub(super) fn charged_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    let bytes: i64 = conn
        .db()
        .query_row(
            "SELECT coalesce(sum(length(CAST(name AS BLOB))+length(CAST(value_json AS BLOB))),0) FROM service_records",
            [],
            |row| row.get(0),
        )
        .map_err(failed_here!())?;
    repository::bytes_from_sql(bytes)
}
