//! Native script inputs shared by the decoder and installed SQL Server capture.
use culprit_mssql_knowledge::columnstore_rowgroups::MssqlColumnstoreTarget;
use culprit_mssql_knowledge::row::{NativeRow, Val};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
pub fn selection() -> MssqlColumnstoreTarget {
    MssqlColumnstoreTarget {
        table: MssqlObjectIdentity {
            database_id: 7,
            object_id: 100,
            created_without_offset: "2020-01-01T00:00:00.000".into(),
        },
        index_id: 1,
        table_modified_without_offset: "2020-01-01T00:00:00.000".into(),
        partition_number: Some(1),
    }
}
pub fn target_row() -> NativeRow {
    NativeRow::of(&[
        ("schema_name", Val::Text("dbo".into())),
        ("database_id", Val::Int(7)),
        ("object_id", Val::Int(100)),
        ("index_id", Val::Int(1)),
        ("created_without_offset", Val::Text("2020-01-01T00:00:00.000".into())),
        ("modified_without_offset", Val::Text("2020-01-01T00:00:00.000".into())),
        ("observed_at", Val::Text("2020-01-01T06:00:00.2Z".into())),
        ("index_type", Val::Int(5)),
        ("is_memory_optimized", Val::Int(0)),
        ("can_view_definition", Val::Int(1)),
        ("partition_present", Val::Int(1)),
        ("layout_available", Val::Int(1)),
    ])
}
pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(7)),
        ("object_id", Val::Int(100)),
        ("index_id", Val::Int(1)),
        ("partition_number", Val::Int(1)),
        ("row_group_id", Val::Int(0)),
        ("index_type", Val::Int(5)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.4Z".into())),
        ("delta_store_hobt_id", Val::Null),
        ("state", Val::Int(3)),
        ("total_rows", Val::Int(2)),
        ("deleted_rows", Val::Int(0)),
        ("size_in_bytes", Val::Int(9007199254740993)),
    ])
}
