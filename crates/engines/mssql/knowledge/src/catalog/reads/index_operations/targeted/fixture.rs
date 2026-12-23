use crate::catalog::reads::index_operations::fixture::row;
use crate::row::{NativeRow, Val, replace};

pub fn point_row() -> NativeRow {
    let native = replace(
        &row(),
        &[
            ("database_id", Val::Int(7)),
            ("object_id", Val::Int(9_007_199)),
            ("schema_name", Val::Text("dbo".into())),
            ("object_name", Val::Text("orders".into())),
            ("index_name", Val::Text("PK_orders".into())),
            ("page_latch_wait_count", Val::Int(3)),
            ("page_latch_wait_in_ms", Val::Int(9_007_199_254_740_993)),
            ("page_io_latch_wait_count", Val::Null),
        ],
    );
    let mut fields = native.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("target_ordinal", Val::Int(0)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("catalog_partition_id", Val::Int(9_007_199_254_740_993)),
        ("catalog_hobt_id", Val::Int(9_007_199_254_740_994)),
        ("catalog_index_type", Val::Int(1)),
        ("object_created_without_offset", Val::Text("2019-02-01T04:00:00".into())),
        ("object_modified_without_offset", Val::Text("2019-03-01T04:00:00".into())),
    ]);
    NativeRow::of(&fields)
}
