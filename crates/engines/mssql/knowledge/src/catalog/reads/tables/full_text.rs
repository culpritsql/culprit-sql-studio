//! A one-to-zero-or-one persisted catalog companion, never a full-text population/queue traversal.
use crate::catalog::reads::optional_columns::{OptionalColumn, OptionalColumns};
use crate::catalog::tables::{MssqlFullTextChangeTracking, MssqlFullTextIndex, MssqlTableFullText};
use crate::catalog::visibility::code;
use crate::row::{NativeRow, invalid_data, optional_boolean, optional_integer, optional_text};
use culprit_model::Result;
use culprit_mssql_portable::reports::catalog::MssqlCatalogAvailability;

const CATALOG: &str = "sys.fulltext_indexes";
const COLUMNS: [(OptionalColumn, &str); 6] = [
    (OptionalColumn::new(CATALOG, "object_id", "int", 9), "object_id"),
    (OptionalColumn::new(CATALOG, "unique_index_id", "int", 9), "unique_index_id"),
    (OptionalColumn::new(CATALOG, "fulltext_catalog_id", "int", 9), "catalog_id"),
    (OptionalColumn::new(CATALOG, "is_enabled", "bit", 9), "enabled"),
    (OptionalColumn::new(CATALOG, "change_tracking_state", "char(1)", 9), "change_tracking"),
    (OptionalColumn::new(CATALOG, "has_crawl_completed", "bit", 9), "last_crawl_completed"),
];
pub(super) fn columns() -> impl Iterator<Item = OptionalColumn> {
    COLUMNS.into_iter().map(|(column, _)| column)
}

/// The fields of a row, and the view that they come from. Without one of its columns the view says nothing.
pub(super) fn projection(columns: &OptionalColumns) -> (String, String) {
    let availability = columns.availability_of_all(&COLUMNS.map(|(column, _)| column));
    let is_available = availability == MssqlCatalogAvailability::Available;
    let fields = COLUMNS.map(|(column, field)| {
        let value = if is_available { columns.value(column, "ft") } else { column.absent() };
        format!("{value} AS full_text_{field},")
    });
    let join = if is_available { format!("LEFT JOIN {CATALOG} ft ON ft.object_id=t.object_id") } else { String::new() };
    (format!("{}{} AS full_text_availability", fields.concat(), code(availability)), join)
}

pub fn decode(row: &NativeRow, table_object_id: u32) -> Result<MssqlTableFullText> {
    let availability = crate::catalog::visibility::availability(row, "full_text_availability")?;
    let object_id = native_id(row, "full_text_object_id")?;
    let index = MssqlFullTextIndex {
        unique_index_id: native_id(row, "full_text_unique_index_id")?,
        catalog_id: native_id(row, "full_text_catalog_id")?,
        enabled: optional_boolean(row, "full_text_enabled")?,
        change_tracking: match optional_text(row, "full_text_change_tracking")?.as_deref() {
            Some("M") => Some(MssqlFullTextChangeTracking::Manual),
            Some("A") => Some(MssqlFullTextChangeTracking::Automatic),
            Some("O") => Some(MssqlFullTextChangeTracking::Off),
            None => None,
            _ => return Err(invalid_data()),
        },
        last_crawl_completed: optional_boolean(row, "full_text_last_crawl_completed")?,
    };
    if object_id.is_some_and(|id| id != table_object_id)
        || (availability != MssqlCatalogAvailability::Available && object_id.is_some())
    {
        return Err(invalid_data());
    }
    let index = match object_id {
        Some(_) => Some(index),
        None if index.unique_index_id.is_none()
            && index.catalog_id.is_none()
            && index.enabled.is_none()
            && index.change_tracking.is_none()
            && index.last_crawl_completed.is_none() =>
        {
            None
        }
        None => return Err(invalid_data()),
    };
    let state = MssqlTableFullText { availability, index };
    state.is_valid().then_some(state).ok_or_else(invalid_data)
}

fn native_id(row: &NativeRow, name: &str) -> Result<Option<u32>> {
    optional_integer(row, name)?
        .map(|value| u32::try_from(value).ok().filter(|id| *id > 0 && *id <= i32::MAX as u32).ok_or_else(invalid_data))
        .transpose()
}

#[cfg(test)]
mod tests;
