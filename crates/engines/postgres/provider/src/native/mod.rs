//! Native statistics readers shared by interactive projection and background capture.
pub(crate) mod activity;
pub(crate) mod catalog {
    pub use culprit_pgwire_host::catalog::*;
    pub use culprit_postgres_knowledge::family::catalog::{DefinitionRead, DefinitionText, statistics_visible};
}
#[cfg(test)]
mod cleanup;
pub(crate) mod indexes;
pub(crate) mod instance;
pub(crate) mod jobs;
pub(crate) mod local_context;
pub(crate) mod memory;
pub(crate) mod metadata;
pub(crate) mod operational;
pub(crate) mod relations;
pub(crate) mod replication;
pub(crate) mod sequences;
pub(crate) mod sessions;
pub(crate) mod settings;
pub(crate) mod statements;
#[cfg(test)]
mod transaction_metadata;
use crate::{read::QueryRead, rows::Row};
use culprit_model::Result;
use culprit_protocol::CollectionStop;

pub(crate) fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}
pub(crate) fn text(row: &Row, field: &str) -> Result<String> {
    row.text(field).filter(|value| !value.is_empty()).ok_or_else(invalid)
}
/// PostgreSQL serializes native oid fields as JSON strings. Require their exact positive
/// 32-bit representation; coercion would hide a different projection or malformed identity.
pub(crate) fn json_oid<'a>(values: &'a serde_json::Value, field: &str) -> Result<&'a str> {
    values
        .get(field)
        .and_then(serde_json::Value::as_str)
        .filter(|value| value.parse::<u32>().is_ok_and(|oid| oid > 0 && oid.to_string() == *value))
        .ok_or_else(invalid)
}
pub(crate) fn integer(row: &Row, field: &str) -> Result<u64> {
    text(row, field)?.parse::<u64>().map_err(|_| invalid())
}
pub(crate) fn flag(row: &Row, field: &str) -> Result<bool> {
    match row.value(field) {
        Some(Some("t" | "true" | "on" | "1")) => Ok(true),
        Some(Some("f" | "false" | "off" | "0")) => Ok(false),
        _ => Err(invalid()),
    }
}
pub(crate) async fn one<R: QueryRead>(reader: &mut R, sql: &str) -> Result<Row> {
    let mut rows = reader.query(sql, 2).await?;
    if rows.len() != 1 {
        return Err(invalid());
    }
    Ok(rows.remove(0))
}
pub(crate) use culprit_postgres_knowledge::family::iso_micros as iso;

pub(crate) mod readable_secondary_recovery;

#[cfg(test)]
mod tests;
