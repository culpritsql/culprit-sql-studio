use crate::catalog::check_constraints::MssqlCheckConstraint;
use crate::row::{NativeRow, Val};
use culprit_model::Result;

pub fn decode(row: &NativeRow, limit: usize) -> Result<MssqlCheckConstraint> {
    MssqlCheckConstraint::decode(row, limit, crate::test_support::engine().grammar())
}

pub fn row() -> NativeRow {
    let definition = "([amount]>=(42))";
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("object_id", Val::Int(102)),
        ("constraint_schema", Val::Text("dbo".into())),
        ("name", Val::Text("CK_child_amount".into())),
        ("created_without_offset", Val::Text("2026-11-10T07:01:00.123".into())),
        ("modified_without_offset", Val::Text("2026-11-10T07:02:00.123".into())),
        ("parent_id", Val::Int(100)),
        ("parent_schema", Val::Text("dbo".into())),
        ("parent_table", Val::Text("Child".into())),
        ("parent_created_without_offset", Val::Text("2026-11-10T07:00:00.123".into())),
        ("parent_column_id", Val::Int(0)),
        ("is_disabled", Val::Int(1)),
        ("is_not_trusted", Val::Int(1)),
        ("is_not_for_replication", Val::Int(0)),
        ("is_system_named", Val::Int(0)),
        ("uses_database_collation", Val::Int(0)),
        ("definition_bytes", Val::Int(definition.encode_utf16().count() as i64 * 2)),
        ("definition_value", Val::Text(definition.into())),
    ])
}
