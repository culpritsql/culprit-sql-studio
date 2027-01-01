//! Which tables keep their history, and for how long.
use crate::catalog::reads::optional_columns::{OptionalColumn, OptionalColumns};
use crate::catalog::tables::MssqlTableTemporalConfiguration;
use crate::row::{NativeRow, invalid_data, optional_text};
use culprit_model::Result;

const COLUMNS: [OptionalColumn; 6] = [
    OptionalColumn::new("sys.tables", "temporal_type", "tinyint", 13),
    OptionalColumn::new("sys.tables", "temporal_type_desc", "nvarchar(60)", 13),
    OptionalColumn::new("sys.tables", "history_table_id", "int", 13),
    OptionalColumn::new("sys.tables", "history_retention_period", "int", 14),
    OptionalColumn::new("sys.tables", "history_retention_period_unit", "int", 14),
    OptionalColumn::new("sys.tables", "history_retention_period_unit_desc", "nvarchar(10)", 14),
];
pub fn field_names() -> impl Iterator<Item = &'static str> {
    COLUMNS.into_iter().map(|column| column.name)
}
pub(super) fn columns() -> impl Iterator<Item = OptionalColumn> {
    COLUMNS.into_iter()
}
pub(super) fn projection(columns: &OptionalColumns) -> String {
    COLUMNS
        .map(|column| {
            let (value, name) = (columns.value(column, "t"), column.name);
            format!("{value} AS {name},{} AS {name}_availability", columns.code(column))
        })
        .join(",")
}
pub fn decode(row: &NativeRow) -> Result<MssqlTableTemporalConfiguration> {
    let availability = |name: &str| crate::catalog::visibility::availability(row, &format!("{name}_availability"));
    let value = MssqlTableTemporalConfiguration {
        temporal_type_availability: availability("temporal_type")?,
        temporal_type: crate::row::optional_code::<u8>(row, "temporal_type")?,
        temporal_type_desc_availability: availability("temporal_type_desc")?,
        temporal_type_desc: optional_text(row, "temporal_type_desc")?,
        history_table_id_availability: availability("history_table_id")?,
        history_table_id: crate::row::optional_code::<u32>(row, "history_table_id")?,
        history_retention_period_availability: availability("history_retention_period")?,
        history_retention_period: crate::row::optional_code::<i32>(row, "history_retention_period")?,
        history_retention_period_unit_availability: availability("history_retention_period_unit")?,
        history_retention_period_unit: crate::row::optional_code::<i32>(row, "history_retention_period_unit")?,
        history_retention_period_unit_desc_availability: availability("history_retention_period_unit_desc")?,
        history_retention_period_unit_desc: optional_text(row, "history_retention_period_unit_desc")?,
    };
    value.is_valid().then_some(value).ok_or_else(invalid_data)
}

#[cfg(test)]
mod read_tests;
