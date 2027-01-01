//! One native aggregate supplies the original active subset and the independent all-retained population.
use super::*;
use crate::catalog::database_properties::DatabasePropertyCode;
use crate::row::{database_writable, optional_integer, optional_text, text};
use crate::suspect_pages::{
    PageDamage, PagesBeforeDatabase, READ, SuspectPage, SuspectPageRow, SuspectPageSample, sample,
};
use culprit_model::Counter;
use culprit_model::time::canonical_time;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub fn query() -> String {
    READ.query.to_owned()
}

pub fn decode(rows: &[crate::row::NativeRow]) -> Result<SuspectPageSample> {
    let [row] = rows else { return Err(invalid_data()) };
    let code = integer(row, "native_error")?;
    let point = if code == 0 {
        Some(SuspectPageRow {
            database: text(row, "database_name")?,
            native_database_id: crate::row::code(row, "native_database_id")?,
            database_writable: database_writable(row)?,
            active_rows: Counter::new(crate::row::code(row, "count")?),
            retained_rows: Counter::new(crate::row::code(row, "retained_rows")?),
            table_is_full: integer(row, "table_is_full")? != 0,
            page_verify: page_verify(row)?,
            last_good_checkdb_without_offset: optional_text(row, "last_good_checkdb_without_offset")?,
            before_database: before_database(row)?,
            last_reported_time_without_offset: optional_text(row, "last_native_at")?,
            pages: pages(row)?,
        })
    } else {
        None
    };
    let row_value = SuspectPageRow::from_batch(code, point).map_err(|error| {
        if CollectionStop::from_error(&error) == CollectionStop::InvalidPage { invalid_data() } else { error }
    })?;
    sample(row_value, culprit_model::UtcInstant::try_from(canonical_time(&text(row, "observed_at")?)?)?)
}

fn before_database(row: &crate::row::NativeRow) -> Result<Option<PagesBeforeDatabase>> {
    let pages = Counter::new(crate::row::code(row, "before_database")?);
    let since = optional_text(row, "database_created_without_offset")?;
    let before = |since| PagesBeforeDatabase { pages, database_since_without_offset: since };
    Ok(since.filter(|_| pages.get() > 0).map(before))
}

/// A login that doesn't see the database in the catalog gets neither the code nor its name.
fn page_verify(row: &crate::row::NativeRow) -> Result<Option<DatabasePropertyCode>> {
    let code = optional_integer(row, "page_verify_option")?;
    let code = code.map(u8::try_from).transpose().map_err(|_| invalid_data())?;
    let description = optional_text(row, "page_verify_option_desc")?;
    Ok((code.is_some() || description.is_some()).then_some(DatabasePropertyCode { code, description }))
}

#[derive(serde::Deserialize)]
struct NativePage {
    file_id: u32,
    page_id: u32,
    event_type: u32,
    last_reported: String,
    minutes_ago: u32,
}

fn pages(row: &crate::row::NativeRow) -> Result<Vec<SuspectPage>> {
    let Some(listed) = optional_text(row, "pages")? else { return Ok(Vec::new()) };
    let listed: Vec<NativePage> = serde_json::from_str(&listed).map_err(|_| invalid_data())?;
    let page = |page: NativePage| {
        Ok(SuspectPage {
            file_id: page.file_id,
            page_id: page.page_id,
            damage: PageDamage::of_event(page.event_type).ok_or_else(invalid_data)?,
            last_reported_time_without_offset: page.last_reported,
            minutes_ago: Some(page.minutes_ago),
        })
    };
    listed.into_iter().map(page).collect()
}

#[cfg(test)]
mod tests;
