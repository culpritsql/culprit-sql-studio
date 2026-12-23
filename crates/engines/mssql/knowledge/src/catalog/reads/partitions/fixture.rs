use crate::catalog::partitions::Boundary;
use crate::row::{NativeRow, Val};
use culprit_model::Result;

pub fn decode(row: &NativeRow, maximum_bytes: usize) -> Result<Boundary> {
    Boundary::decode(row, maximum_bytes, crate::test_support::engine().grammar())
}

pub fn row() -> NativeRow {
    let display = "N'2026-11-10T00:00:00.1234567'";
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("object_id", Val::Int(100)),
        ("schema_name", Val::Text("dbo".into())),
        ("table_name", Val::Text("events".into())),
        ("created_without_offset", Val::Text("2026-11-01T08:00:00.003".into())),
        ("index_id", Val::Int(0)),
        ("index_name", Val::Null),
        ("index_disabled", Val::Int(0)),
        ("index_hypothetical", Val::Int(0)),
        ("scheme_id", Val::Int(65_537)),
        ("scheme_name", Val::Text("ps_events".into())),
        ("function_id", Val::Int(65_536)),
        ("function_name", Val::Text("pf_events".into())),
        ("function_created_without_offset", Val::Text("2026-11-01T07:00:00.003".into())),
        ("function_modified_without_offset", Val::Text("2026-11-01T09:00:00.007".into())),
        ("fanout", Val::Int(2)),
        ("boundary_value_on_right", Val::Int(1)),
        ("parameter_id", Val::Int(1)),
        ("parameter_type_schema", Val::Text("sys".into())),
        ("parameter_type", Val::Text("datetime2".into())),
        ("system_type_id", Val::Int(42)),
        ("user_type_id", Val::Int(42)),
        ("max_length", Val::Int(8)),
        ("precision", Val::Int(27)),
        ("scale", Val::Int(7)),
        ("collation_name", Val::Null),
        ("boundary_id", Val::Int(1)),
        ("value_is_null", Val::Int(0)),
        ("native_value_type", Val::Text("datetime2".into())),
        ("native_value_sha256", Val::Text("A".repeat(64))),
        ("boundary_bytes", Val::Int(display.encode_utf16().count() as i64 * 2)),
        ("boundary_value", Val::Text(display.into())),
    ])
}
