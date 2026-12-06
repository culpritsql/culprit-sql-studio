//! Table metadata and partition accounting share one native relation for scans and streamed capture.
use crate::{
    read::{NativeRead, Parameter, ReadError, invalid_data, optional_boolean, optional_integer, optional_text, text},
    value::Rec,
};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::{
    projection::ProjectedTable,
    tables::{MssqlTableSizeSource, MssqlTableSnapshot, MssqlTableStorageConfiguration},
};
use culprit_protocol::CollectionStop;

mod full_text;
mod temporal;

const MAX_APPLICATION_TABLES: usize = 10_000;
pub(crate) struct Layout {
    with_partition_statistics: bool,
}
impl Layout {
    pub(crate) fn new(with_partition_statistics: bool) -> Self {
        Self { with_partition_statistics }
    }
}

pub(crate) fn select_sql(layout: &Layout) -> String {
    full_text::query(|columns, join| table_query(layout, columns, join))
}

fn table_query(layout: &Layout, full_text_columns: &str, full_text_join: &str) -> temporal::QueryParts {
    let (before_temporal, after_temporal) = culprit_mssql_knowledge::catalog::sql::tables(
        layout.with_partition_statistics,
        full_text_columns,
        full_text_join,
    );
    temporal::QueryParts {
        before_temporal,
        companion_expression: crate::indexes::configuration::columns_expression(false, "t"),
        after_temporal,
    }
}

pub(crate) fn decode(row: &Rec, layout: &Layout) -> Result<MssqlTableSnapshot> {
    let count = |name| optional_text(row, name);
    let sizes_available = optional_boolean(row, "sizes_available")?.ok_or_else(invalid_data)?;
    let size_source = if !sizes_available {
        MssqlTableSizeSource::Unavailable
    } else if layout.with_partition_statistics {
        MssqlTableSizeSource::PartitionStatistics
    } else {
        MssqlTableSizeSource::CatalogAllocations
    };
    let identity = culprit_mssql_knowledge::catalog::object_identity(row, "object_id", "created_without_offset")?;
    let full_text = full_text::decode(row, identity.object_id)?;
    let mut value = MssqlTableSnapshot {
        identity,
        full_text,
        heap_configuration: None,
        storage_configuration: storage_configuration(row)?,
        temporal_configuration: temporal::decode(row)?,
        tracked_by_cdc: optional_boolean(row, "is_tracked_by_cdc")?,
        schema: text(row, "schema_name")?,
        name: text(row, "table_name")?,
        modified_without_offset: text(row, "modified_without_offset")?,
        estimated_rows: count("row_count")?,
        reserved_bytes: count("reserved_bytes")?,
        data_bytes: count("data_bytes")?,
        index_bytes: count("index_bytes")?,
        in_row_bytes: count("in_row_bytes")?,
        lob_bytes: count("lob_bytes")?,
        row_overflow_bytes: count("overflow_bytes")?,
        has_primary_key: optional_boolean(row, "has_primary_key")?,
        is_heap: optional_boolean(row, "is_heap")?,
        size_source,
    };
    value.heap_configuration = crate::indexes::configuration::heap(row, &value)?;
    if !value.is_valid() {
        return Err(invalid_data());
    }
    Ok(value)
}

pub(crate) struct TableRead {
    pub tables: Vec<ProjectedTable>,
    pub complete_scope: bool,
}
pub(crate) async fn application<R: NativeRead>(reader: &mut R, with_partition_statistics: bool) -> Result<TableRead> {
    let complete_scope = crate::catalog_visibility::complete(reader).await?;
    let layout = Layout::new(with_partition_statistics);
    let rows = reader
        .query(
            &select_sql(&layout),
            vec![Parameter::Integer((MAX_APPLICATION_TABLES + 1) as i64)],
            MAX_APPLICATION_TABLES + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > MAX_APPLICATION_TABLES {
        return Err(CollectionStop::RowLimit.error());
    }
    let tables = rows.iter().map(|row| decode(row, &layout).and_then(project)).collect::<Result<Vec<_>>>()?;
    Ok(TableRead { tables, complete_scope })
}
fn storage_configuration(row: &Rec) -> Result<MssqlTableStorageConfiguration> {
    let value = MssqlTableStorageConfiguration {
        memory_optimized: optional_boolean(row, "is_memory_optimized")?,
        durability: optional_integer(row, "durability")?
            .map(|code| u8::try_from(code).map_err(|_| invalid_data()))
            .transpose()?,
        durability_desc: optional_text(row, "durability_desc")?,
    };
    value.is_valid().then_some(value).ok_or_else(invalid_data)
}

fn project(value: MssqlTableSnapshot) -> Result<ProjectedTable> {
    value.into_table_stat().ok_or_else(culprit_mssql_knowledge::catalog::visibility::unavailable)
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;

#[cfg(any(test, feature = "native-test-support"))]
mod native_tests;
#[cfg(feature = "native-test-support")]
pub use native_tests::{FullTextFixture, TableRetentionLayout, run_full_text_catalog};
