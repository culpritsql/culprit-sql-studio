//! Shared native clock and exact row-field parsing.
use crate::row::{NativeRow, Val, invalid_data, optional_text, text};
use culprit_model::{Counter, Result};
pub fn value<'a>(row: &'a NativeRow, name: &str) -> Result<&'a Val> {
    row.columns().find(|(column, _)| *column == name).map(|(_, value)| value).ok_or_else(invalid_data)
}

pub fn age(row: &NativeRow, start: &str) -> Result<Option<Counter>> {
    Ok(optional_text(row, start)?.map(|start| age_since(row, &start)).transpose()?.flatten())
}

/// `None` if it begins after the clock of this row was read.
pub fn age_since(row: &NativeRow, start: &str) -> Result<Option<Counter>> {
    let parse = |value: &str| culprit_model::time::parse_local_time(value).ok_or_else(invalid_data);
    let now = parse(&text(row, "native_observed_at")?)?;
    let start = parse(start)?;
    Ok(Counter::from_i64((now - start).num_milliseconds()).filter(|_| start <= now))
}
