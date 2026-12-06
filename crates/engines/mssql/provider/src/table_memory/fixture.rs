//! Native script inputs shared by the decoder and installed SQL Server capture.

use crate::read::scripted_input::replace;
use culprit_mssql_knowledge::row::{NativeRow, Val};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
pub fn selection() -> MssqlObjectIdentity {
    MssqlObjectIdentity { database_id: 7, object_id: 100, created_without_offset: "2020-01-01T00:00:00.0000000".into() }
}
pub fn target_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(7)),
        ("object_id", Val::Int(100)),
        ("created_without_offset", Val::Text("2020-01-01T00:00:00.000".into())),
        ("modified_without_offset", Val::Text("2020-01-01T00:00:00.000".into())),
        ("observed_at", Val::Text("2020-01-01T06:00:00.2Z".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("schema_name", Val::Text("dbo".into())),
        ("table_name", Val::Text("Hot".into())),
        ("is_memory_optimized", Val::Int(1)),
        ("xtp_supported", Val::Int(1)),
        ("dmv_permission", Val::Int(1)),
        ("table_visibility", Val::Int(1)),
        ("layout_available", Val::Int(1)),
        ("row_present", Val::Int(1)),
        ("memory_allocated_for_table_kb", Val::Int(9007199254740993)),
        ("memory_used_by_table_kb", Val::Int(0)),
        ("memory_allocated_for_indexes_kb", Val::Null),
        ("memory_used_by_indexes_kb", Val::Int(4)),
    ])
}
pub fn row() -> NativeRow {
    replace(&target_row(), &[("observed_at", Val::Text("2020-01-01T06:00:00.4Z".into()))])
}
