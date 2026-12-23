//! The column names a server lists for a view that has every known column.
use crate::resources::native_fields::MssqlNativeField;
use crate::row::{NativeRow, Val};

pub fn all_columns(fields: &[MssqlNativeField]) -> Vec<NativeRow> {
    fields.iter().map(|field| NativeRow::of(&[("name", Val::Text(field.name.into()))])).collect()
}
