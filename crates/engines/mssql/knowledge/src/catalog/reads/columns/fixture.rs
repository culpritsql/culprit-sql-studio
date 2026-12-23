use crate::catalog::columns::NativeColumn;
use crate::row::{NativeRow, Val};
use culprit_model::Result;

pub fn decode(row: &NativeRow, limit: usize) -> Result<NativeColumn> {
    NativeColumn::decode(row, limit, crate::test_support::engine().grammar())
}

pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("object_id", Val::Int(100)),
        ("created_without_offset", Val::Text("2026-11-10T07:00:00.123".into())),
        ("modified_without_offset", Val::Text("2026-11-10T07:01:00.123".into())),
        ("schema_name", Val::Text("dbo".into())),
        ("table_name", Val::Text("Child".into())),
        ("column_name", Val::Text("owner\u{1f}name".into())),
        ("column_id", Val::Int(3)),
        ("user_type_id", Val::Int(231)),
        ("system_type_id", Val::Int(231)),
        ("type_schema", Val::Text("sys".into())),
        ("type_name", Val::Text("nvarchar".into())),
        ("max_length", Val::Int(80)),
        ("precision", Val::Int(0)),
        ("scale", Val::Int(0)),
        ("is_nullable", Val::Int(0)),
        ("is_identity", Val::Int(0)),
        ("is_computed", Val::Int(0)),
        ("collation_name", Val::Text("Latin1_General_100_CI_AS".into())),
        ("default_object_id", Val::Int(101)),
        ("default_bytes", Val::Int(36)),
        ("default_value", Val::Text("(N'private-owner')".into())),
        ("computed_bytes", Val::Null),
        ("computed_value", Val::Null),
    ])
}
