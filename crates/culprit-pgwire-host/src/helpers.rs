//! Shared row decoding and SQL helpers for PostgreSQL-wire catalogs and activity projections.
use crate::read::QueryRead;
use culprit_model::Result;
use culprit_pgwire::rows::Row;
use culprit_protocol::CollectionStop;

pub fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

pub fn text(row: &Row, field: &str) -> Result<String> {
    row.text(field).filter(|value| !value.is_empty()).ok_or_else(invalid)
}

/// PostgreSQL serializes native oid fields as JSON strings. Require their exact positive
/// 32-bit representation; coercion would hide a different projection or malformed identity.
pub fn json_oid<'a>(values: &'a serde_json::Value, field: &str) -> Result<&'a str> {
    values
        .get(field)
        .and_then(serde_json::Value::as_str)
        .filter(|value| value.parse::<u32>().is_ok_and(|oid| oid > 0 && oid.to_string() == *value))
        .ok_or_else(invalid)
}

pub fn integer(row: &Row, field: &str) -> Result<u64> {
    text(row, field)?.parse::<u64>().map_err(|_| invalid())
}

pub fn flag(row: &Row, field: &str) -> Result<bool> {
    match row.value(field) {
        Some(Some("t" | "true" | "on" | "1")) => Ok(true),
        Some(Some("f" | "false" | "off" | "0")) => Ok(false),
        _ => Err(invalid()),
    }
}

pub async fn one<R: QueryRead>(reader: &mut R, sql: &str) -> Result<Row> {
    let mut rows = reader.query(sql, 2).await?;
    if rows.len() != 1 {
        return Err(invalid());
    }
    Ok(rows.remove(0))
}

pub fn iso_micros(expression: &str) -> String {
    format!("pg_catalog.to_char(({expression}) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")
}

pub fn leading_keyword(text: &str) -> Option<String> {
    let mut rest = text.trim_start();
    loop {
        if let Some(after) = rest.strip_prefix("--") {
            rest = after.split_once('\n').map(|(_, r)| r).unwrap_or("").trim_start();
        } else if let Some(after) = rest.strip_prefix("/*") {
            rest = after.split_once("*/").map(|(_, r)| r).unwrap_or("").trim_start();
        } else if let Some(after) = rest.strip_prefix('(') {
            rest = after.trim_start();
        } else {
            break;
        }
    }
    let word: String = rest.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    (!word.is_empty()).then(|| word.to_ascii_lowercase())
}
