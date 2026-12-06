//! Shared decoding helpers over [`culprit_protocol::NativeRow`] for PostgreSQL knowledge modules.
use culprit_model::Result;
use culprit_protocol::{CollectionStop, NativeRow};

pub(crate) fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

pub(crate) fn opt_text(row: &impl NativeRow, field: &str) -> Option<String> {
    row.value(field).flatten().map(str::to_owned)
}

pub(crate) fn text(row: &impl NativeRow, field: &str) -> Result<String> {
    opt_text(row, field).filter(|value| !value.is_empty()).ok_or_else(invalid)
}

pub(crate) fn string(row: &impl NativeRow, field: &str) -> String {
    opt_text(row, field).unwrap_or_default()
}

pub(crate) fn number(row: &impl NativeRow, field: &str) -> Option<f64> {
    row.value(field).flatten()?.trim().parse::<f64>().ok().filter(|value| value.is_finite())
}

pub(crate) fn flag(row: &impl NativeRow, field: &str) -> bool {
    matches!(row.value(field).flatten(), Some("t" | "true" | "on" | "1"))
}

pub(crate) fn flag_strict(row: &impl NativeRow, field: &str) -> Result<bool> {
    match row.value(field) {
        Some(Some("t" | "true" | "on" | "1")) => Ok(true),
        Some(Some("f" | "false" | "off" | "0")) => Ok(false),
        _ => Err(invalid()),
    }
}

pub(crate) fn integer(row: &impl NativeRow, field: &str) -> Result<u64> {
    text(row, field)?.parse::<u64>().map_err(|_| invalid())
}
