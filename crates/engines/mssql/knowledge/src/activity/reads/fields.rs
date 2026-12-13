//! Shared native clock and exact row-field parsing.
use crate::row::{NativeRow, Val, invalid_data, optional_text, text};
use culprit_model::Result;
pub fn value<'a>(row: &'a NativeRow, name: &str) -> Result<&'a Val> {
    row.columns().find(|(column, _)| *column == name).map(|(_, value)| value).ok_or_else(invalid_data)
}

pub fn age(row: &NativeRow, start: &str) -> Result<Option<String>> {
    let Some(start) = optional_text(row, start)? else {
        return Ok(None);
    };
    let parse =
        |value: &str| chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f").map_err(|_| invalid_data());
    let now = parse(&text(row, "native_observed_at")?)?;
    let start = parse(&start)?;
    Ok((start <= now).then(|| (now - start).num_milliseconds().to_string()))
}
