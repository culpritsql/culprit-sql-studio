//! Native catalog rows shared with the host capture fixture.
use crate::value::{Rec, Val};


pub(crate) fn row() -> Rec {
    let definition = "([amount]>=(42))";
    Rec::of(&[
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
