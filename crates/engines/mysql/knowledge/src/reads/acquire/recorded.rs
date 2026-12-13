//! Changes MySQL and MariaDB date themselves: a table's CREATE_TIME moves whenever ALTER TABLE rebuilds or changes it
//! (adding an index or a column included), routines and triggers keep when they were created or altered, and MySQL 8
//! records when each global setting was last SET. Catalog and performance_schema only.

use crate::catalog::{
    CatalogChange, RECORDED_ROUTINES_SQL, RECORDED_SETTINGS_SQL, RECORDED_TABLES_SQL, RECORDED_TRIGGERS_SQL,
    decode_routine_change, decode_setting_change, decode_table_change, decode_trigger_change,
};
use crate::reads::session::Value;
use culprit_model::{Result, period::sql_timestamp};

use crate::reads::session::query_with;

/// Changes to `database` since `since`. The session has no default database, so these reads never count as the
/// application's workload where the server keeps no statement text to tell them apart (MySQL 5.7, MariaDB).
pub async fn changes(
    conn: &mut impl crate::reads::session::QueryRead,
    database: &str,
    since: &str,
) -> Result<Vec<CatalogChange>> {
    // The session runs in UTC, so TIMESTAMP columns compare and print in UTC.
    let Some(since) = sql_timestamp(since) else { return Ok(Vec::new()) };
    let schema_since = || vec![Value::from(database), Value::from(since.as_str())];
    let mut out = Vec::new();
    for r in query_with(conn, RECORDED_TABLES_SQL, schema_since()).await? {
        if let Some(change) = decode_table_change(&r) {
            out.push(change);
        }
    }
    for r in query_with(conn, RECORDED_ROUTINES_SQL, schema_since()).await.unwrap_or_default() {
        if let Some(change) = decode_routine_change(&r) {
            out.push(change);
        }
    }
    for r in query_with(conn, RECORDED_TRIGGERS_SQL, schema_since()).await.unwrap_or_default() {
        if let Some(change) = decode_trigger_change(&r) {
            out.push(change);
        }
    }
    // MySQL 8 dates every runtime SET; MariaDB has no such table. These only date setting changes the scans saw.
    for r in query_with(conn, RECORDED_SETTINGS_SQL, vec![Value::from(since)]).await.unwrap_or_default() {
        if let Some(change) = decode_setting_change(&r) {
            out.push(change);
        }
    }
    Ok(out)
}
