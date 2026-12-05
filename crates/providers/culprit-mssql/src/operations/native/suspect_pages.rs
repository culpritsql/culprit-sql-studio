//! One native aggregate supplies the original active subset and the independent all-retained population.
use super::*;
use crate::read::{database_writable, optional_text};
use culprit_core::telemetry::*;
use culprit_model::Counter;
use culprit_mssql_knowledge::suspect_pages::{READ, SuspectPageRow};

pub(super) fn query() -> String {
    READ.query.to_owned()
}

pub(super) fn decode(rows: &[crate::value::Rec]) -> Result<SuspectPages> {
    let [row] = rows else { return Err(invalid_data()) };
    let code = integer(row, "native_error")?;
    let point = if code == 0 {
        Some(SuspectPageRow {
            database: text(row, "database_name")?,
            native_database_id: integer(row, "native_database_id")?.try_into().map_err(|_| invalid_data())?,
            database_writable: database_writable(row)?,
            active_rows: Counter::new(integer(row, "count")?.try_into().map_err(|_| invalid_data())?),
            retained_rows: Counter::new(integer(row, "retained_rows")?.try_into().map_err(|_| invalid_data())?),
            last_reported_time_without_offset: optional_text(row, "last_native_at")?,
        })
    } else {
        None
    };
    let row_value = SuspectPageRow::from_batch(code, point).map_err(|error| {
        if CollectionStop::from_error(&error) == CollectionStop::InvalidPage { invalid_data() } else { error }
    })?;
    Ok(SuspectPages {
        row: row_value,
        observed_at: culprit_model::UtcInstant::try_from(canonical_time(&text(row, "observed_at")?)?)?,
    })
}

#[cfg(test)]
pub(crate) mod tests;
