//! Shared decoding helpers over [`culprit_protocol::NativeRow`] for PostgreSQL and YugabyteDB.
use culprit_model::Result;
use culprit_protocol::{CollectionStop, NativeRow};

pub fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

pub fn opt_text(row: &impl NativeRow, field: &str) -> Option<String> {
    row.value(field).flatten().map(str::to_owned)
}

pub fn text(row: &impl NativeRow, field: &str) -> Result<String> {
    opt_text(row, field).filter(|value| !value.is_empty()).ok_or_else(invalid)
}

pub fn string(row: &impl NativeRow, field: &str) -> String {
    opt_text(row, field).unwrap_or_default()
}

pub fn number(row: &impl NativeRow, field: &str) -> Option<f64> {
    row.value(field).flatten()?.trim().parse::<f64>().ok().filter(|value| value.is_finite())
}

pub fn flag(row: &impl NativeRow, field: &str) -> bool {
    matches!(row.value(field).flatten(), Some("t" | "true" | "on" | "1"))
}

pub fn flag_strict(row: &impl NativeRow, field: &str) -> Result<bool> {
    match row.value(field) {
        Some(Some("t" | "true" | "on" | "1")) => Ok(true),
        Some(Some("f" | "false" | "off" | "0")) => Ok(false),
        _ => Err(invalid()),
    }
}

use culprit_protocol::text_query::LIST_SEPARATOR;

pub fn list(row: &impl NativeRow, field: &str) -> Vec<String> {
    opt_text(row, field)
        .map(|value| value.split(LIST_SEPARATOR).filter(|item| !item.is_empty()).map(str::to_string).collect())
        .unwrap_or_default()
}

pub fn integer(row: &impl NativeRow, field: &str) -> Result<u64> {
    text(row, field)?.parse::<u64>().map_err(|_| invalid())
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

/// A scalar observation needs exactly one row. A second row proves ambiguity.
pub async fn one(
    reader: &mut impl culprit_protocol::text_query::QueryRead,
    sql: &str,
) -> Result<culprit_protocol::text_query::Row> {
    let mut rows = reader.query(sql, 2).await?;
    if rows.len() != 1 {
        return Err(invalid());
    }
    Ok(rows.remove(0))
}
