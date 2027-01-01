//! What a columnstore index stores beside its columns.
use crate::catalog::indexes::{
    MAX_MSSQL_INDEX_COLUMNS, MssqlColumnstoreColumn, MssqlColumnstoreConfiguration, MssqlIndexSnapshot,
};
use crate::catalog::reads::optional_columns::{OptionalColumn, OptionalColumns};
use crate::row::{NativeRow, invalid_data};
use culprit_model::Result;
use culprit_mssql_portable::plan::MssqlCatalogIndexColumn;
use serde::Deserialize;

const DELAY: OptionalColumn = OptionalColumn::new("sys.indexes", "compression_delay", "int", 13);
const ORDERING: OptionalColumn = OptionalColumn::new("sys.index_columns", "column_store_order_ordinal", "tinyint", 16);
const CLUSTERING: OptionalColumn =
    OptionalColumn::new("sys.index_columns", "data_clustering_ordinal", "tinyint", 17).only_by_version();
pub(super) const COLUMNS: [OptionalColumn; 3] = [DELAY, ORDERING, CLUSTERING];

/// The row as a server with these columns sends it.
#[cfg(any(test, feature = "native-test-support"))]
pub(super) fn on(row: &NativeRow, release: &OptionalColumns) -> NativeRow {
    use crate::row::{Val, replace, text};
    let fields = [("ordering_availability", ORDERING), ("clustering_availability", CLUSTERING)];
    let row = crate::catalog::reads::optional_columns::fixture::with_codes(row, release, &fields);
    let mut columns = text(&row, "index_columns").unwrap();
    for (_, column) in fields.into_iter().filter(|(_, column)| release.code(*column) != 0) {
        columns = columns.replace(&format!("\"{}\":0", column.name), &format!("\"{}\":null", column.name));
    }
    replace(&row, &[("index_columns", Val::Text(columns))])
}

pub(super) fn projection(columns: &OptionalColumns) -> String {
    format!(
        "{} AS compression_delay,{} AS compression_availability,{} AS ordering_availability,{} AS clustering_availability",
        columns.value(DELAY, "i"),
        columns.code(DELAY),
        columns.code(ORDERING),
        columns.code(CLUSTERING)
    )
}

/// What an index says about each of its columns only if the server orders or clusters by them.
pub(super) fn ordinals(columns: &OptionalColumns) -> String {
    [ORDERING, CLUSTERING].map(|column| format!("{} AS {}", columns.value(column, "ic"), column.name)).join(",")
}

pub(super) struct Columns {
    pub native: Vec<MssqlCatalogIndexColumn>,
    pub columnstore: Vec<MssqlColumnstoreColumn>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeColumn {
    index_column_id: u32,
    column_id: u32,
    name: String,
    key_ordinal: u32,
    descending: bool,
    included: bool,
    #[serde(deserialize_with = "required_nullable_ordinal")]
    column_store_order_ordinal: Option<u8>,
    #[serde(deserialize_with = "required_nullable_ordinal")]
    data_clustering_ordinal: Option<u8>,
}

fn required_nullable_ordinal<'de, D: serde::Deserializer<'de>>(reader: D) -> std::result::Result<Option<u8>, D::Error> {
    Option::<u8>::deserialize(reader)
}

pub(super) fn columns(raw: &str) -> Result<Columns> {
    let values: Vec<NativeColumn> = serde_json::from_str(raw).map_err(|_| invalid_data())?;
    if values.len() > MAX_MSSQL_INDEX_COLUMNS {
        return Err(invalid_data());
    }
    let mut native = Vec::with_capacity(values.len());
    let mut columnstore = Vec::with_capacity(values.len());
    for value in values {
        columnstore.push(MssqlColumnstoreColumn {
            index_column_id: value.index_column_id,
            column_id: value.column_id,
            name: value.name.clone(),
            column_store_order_ordinal: value.column_store_order_ordinal,
            data_clustering_ordinal: value.data_clustering_ordinal,
        });
        native.push(MssqlCatalogIndexColumn {
            index_column_id: value.index_column_id,
            column_id: value.column_id,
            name: value.name,
            key_ordinal: value.key_ordinal,
            descending: value.descending,
            included: value.included,
        });
    }
    Ok(Columns { native, columnstore })
}

pub(super) fn configuration(
    row: &NativeRow,
    index: &MssqlIndexSnapshot,
    columns: Vec<MssqlColumnstoreColumn>,
) -> Result<Option<Box<MssqlColumnstoreConfiguration>>> {
    let compression_delay_availability = crate::catalog::visibility::availability(row, "compression_availability")?;
    let compression_delay_minutes = crate::row::optional_code::<u32>(row, "compression_delay")?;
    let column_store_order_availability = crate::catalog::visibility::availability(row, "ordering_availability")?;
    let data_clustering_availability = crate::catalog::visibility::availability(row, "clustering_availability")?;
    let configuration = MssqlColumnstoreConfiguration {
        table: index.parent_object.clone(),
        index_id: index.index_id,
        schema: index.parent_schema.clone(),
        table_name: index.parent_name.clone(),
        name: index.name.clone(),
        table_modified_without_offset: index.parent_modified_without_offset.clone(),
        compression_delay_availability,
        compression_delay_minutes,
        column_store_order_availability,
        data_clustering_availability,
        columns,
    };
    if !configuration.is_valid() {
        return Err(invalid_data());
    }
    Ok(matches!(index.type_code, 5 | 6).then(|| Box::new(configuration)))
}
