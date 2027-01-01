use crate::catalog::reads::indexes::{IndexState, Layout, NativeIndex, decode_in};
use crate::row::{NativeRow, Val, replace};
use culprit_model::Result;

pub fn decode(row: &NativeRow, layout: &Layout) -> Result<NativeIndex> {
    Ok(decode_in(row, layout, crate::test_support::engine().grammar())?)
}

pub fn row() -> NativeRow {
    let filter = "([owner]=N'private-owner')";
    NativeRow::of(&[
        ("configuration_fill_factor_availability",Val::Int(0)),("configuration_fill_factor",Val::Int(0)),
        ("configuration_is_padded_availability",Val::Int(0)),("configuration_is_padded",Val::Int(0)),
        ("configuration_ignore_dup_key_availability",Val::Int(0)),("configuration_ignore_dup_key",Val::Int(0)),
        ("configuration_allow_row_locks_availability",Val::Int(0)),("configuration_allow_row_locks",Val::Int(1)),
        ("configuration_allow_page_locks_availability",Val::Int(0)),("configuration_allow_page_locks",Val::Int(1)),
        ("configuration_partition_identity_availability",Val::Int(0)),
        ("configuration_data_compression_availability",Val::Int(0)),("configuration_data_compression_desc_availability",Val::Int(0)),
        ("configuration_xml_compression_availability",Val::Int(0)),("configuration_xml_compression_desc_availability",Val::Int(0)),
        ("configuration_partitions",Val::Text("[]".into())),
        ("compression_availability",Val::Int(0)),("ordering_availability",Val::Int(0)),("clustering_availability",Val::Int(0)),("compression_delay",Val::Null),
        ("database_id",Val::Int(5)),("object_id",Val::Int(100)),
        ("created_without_offset",Val::Text("2026-11-10T07:00:00.123".into())),
        ("modified_without_offset",Val::Text("2026-11-10T07:01:00.123".into())),
        ("parent_native_type",Val::Text("U".into())),("schema_name",Val::Text("dbo".into())),("parent_name",Val::Text("Child".into())),
        ("index_id",Val::Int(2)),("index_name",Val::Text("ix_child".into())),
        ("type",Val::Int(2)),("type_desc",Val::Text("NONCLUSTERED".into())),("parent_memory_optimized",Val::Int(0)),
        ("is_unique",Val::Int(0)),("is_primary_key",Val::Int(0)),("is_disabled",Val::Int(0)),("has_filter",Val::Int(1)),
        ("filter_bytes",Val::Int(filter.encode_utf16().count() as i64*2)),("filter_value",Val::Text(filter.into())),
        ("index_columns",Val::Text(r#"[{"index_column_id":1,"column_id":3,"name":"owner\u001fname","key_ordinal":2,"descending":true,"included":false,"column_store_order_ordinal":0,"data_clustering_ordinal":0},{"index_column_id":2,"column_id":1,"name":"id","key_ordinal":1,"descending":false,"included":false,"column_store_order_ordinal":0,"data_clustering_ordinal":0},{"index_column_id":3,"column_id":2,"name":"payload","key_ordinal":0,"descending":false,"included":true,"column_store_order_ordinal":0,"data_clustering_ordinal":0}]"#.into())),
        ("reserved_bytes",Val::Text("81920".into())),("usage_row_present",Val::Int(1)),
        ("user_seeks",Val::Int(9_007_199_254_740_993)),("user_scans",Val::Int(0)),("user_lookups",Val::Int(0)),("user_updates",Val::Int(3)),
        ("last_user_seek",Val::Text("2026-11-10T07:00:10.123".into())),("last_user_scan",Val::Null),
        ("last_user_lookup",Val::Null),("last_user_update",Val::Text("2026-11-10T07:00:10.123".into())),
        ("display_last_read",Val::Text("2026-11-10T05:00:10Z".into())),
        ("counted_since",Val::Text("2026-11-10T05:00:10Z".into())),
    ])
}

pub fn columnstore_row() -> NativeRow {
    replace(&row(), &[
        ("type",Val::Int(5)),("type_desc",Val::Text("CLUSTERED COLUMNSTORE".into())),
        ("has_filter",Val::Int(0)),("filter_bytes",Val::Null),("filter_value",Val::Null),
        ("compression_delay",Val::Int(15)),("clustering_availability",Val::Int(1)),
        ("index_columns",Val::Text(serde_json::json!([
            {"index_column_id":1,"column_id":3,"name":"event_type","key_ordinal":0,"descending":false,"included":true,"column_store_order_ordinal":1,"data_clustering_ordinal":null},
            {"index_column_id":2,"column_id":1,"name":"id","key_ordinal":0,"descending":false,"included":true,"column_store_order_ordinal":0,"data_clustering_ordinal":null}
        ]).to_string())),
    ])
}

/// Of SQL Server 2025, for a login with every right.
pub fn layout(state: IndexState) -> Layout {
    Layout::of_releases(state, culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES).pop().unwrap()
}

/// What that server answers to the question about the columns, which comes before the indexes.
pub fn columns() -> Vec<NativeRow> {
    crate::catalog::reads::optional_columns::fixture::rows(&Layout::columns(), 17, 3)
}
