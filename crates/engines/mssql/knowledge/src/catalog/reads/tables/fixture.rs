use super::Layout;
use crate::row::{NativeRow, Val, replace};

pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("configuration_partition_identity_availability", Val::Int(0)),
        ("configuration_data_compression_availability", Val::Int(0)),
        ("configuration_data_compression_desc_availability", Val::Int(0)),
        ("configuration_xml_compression_availability", Val::Int(0)),
        ("configuration_xml_compression_desc_availability", Val::Int(0)),
        ("configuration_partitions", Val::Text("[]".into())),
        ("database_id", Val::Int(5)),
        ("object_id", Val::Int(100)),
        ("schema_name", Val::Text("dbo".into())),
        ("table_name", Val::Text("Orders".into())),
        ("created_without_offset", Val::Text("2026-11-10T07:00:00.123".into())),
        ("modified_without_offset", Val::Text("2026-11-10T07:01:00.123".into())),
        ("row_count", Val::Text("9007199254740993".into())),
        ("reserved_bytes", Val::Text("81920".into())),
        ("data_bytes", Val::Text("65536".into())),
        ("index_bytes", Val::Text("16384".into())),
        ("in_row_bytes", Val::Text("32768".into())),
        ("lob_bytes", Val::Text("16384".into())),
        ("overflow_bytes", Val::Text("16384".into())),
        ("sizes_available", Val::Int(1)),
        ("is_memory_optimized", Val::Int(0)),
        ("durability", Val::Int(0)),
        ("durability_desc", Val::Text("SCHEMA_AND_DATA".into())),
        ("is_tracked_by_cdc", Val::Int(0)),
        ("temporal_type_availability", Val::Int(0)),
        ("temporal_type", Val::Int(0)),
        ("temporal_type_desc_availability", Val::Int(0)),
        ("temporal_type_desc", Val::Text("NON_TEMPORAL_TABLE".into())),
        ("history_table_id_availability", Val::Int(0)),
        ("history_table_id", Val::Null),
        ("history_retention_period_availability", Val::Int(0)),
        ("history_retention_period", Val::Null),
        ("history_retention_period_unit_availability", Val::Int(0)),
        ("history_retention_period_unit", Val::Null),
        ("history_retention_period_unit_desc_availability", Val::Int(0)),
        ("history_retention_period_unit_desc", Val::Null),
        ("has_primary_key", Val::Int(1)),
        ("is_heap", Val::Int(0)),
        ("full_text_availability", Val::Int(0)),
        ("full_text_object_id", Val::Int(100)),
        ("full_text_unique_index_id", Val::Int(1)),
        ("full_text_catalog_id", Val::Int(3)),
        ("full_text_enabled", Val::Int(0)),
        ("full_text_change_tracking", Val::Text("M".into())),
        ("full_text_last_crawl_completed", Val::Int(1)),
        ("unfinished_index_operation", Val::Null),
        ("unfinished_index_operation_availability", Val::Int(0)),
    ])
}

pub fn without_full_text(availability: i64) -> NativeRow {
    replace(
        &row(),
        &[
            ("full_text_availability", Val::Int(availability)),
            ("full_text_object_id", Val::Null),
            ("full_text_unique_index_id", Val::Null),
            ("full_text_catalog_id", Val::Null),
            ("full_text_enabled", Val::Null),
            ("full_text_change_tracking", Val::Null),
            ("full_text_last_crawl_completed", Val::Null),
        ],
    )
}

/// Of SQL Server 2025, for a login with every right.
pub fn layout(with_partition_statistics: bool) -> Layout {
    Layout::of_releases(with_partition_statistics).pop().unwrap()
}

/// What that server answers to the question about the columns, which comes before the tables.
pub fn columns() -> Vec<NativeRow> {
    crate::catalog::reads::optional_columns::fixture::rows(&Layout::columns(), 17, 3)
}
