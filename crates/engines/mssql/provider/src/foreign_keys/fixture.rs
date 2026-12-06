//! Native catalog rows shared with the host capture fixture.
use crate::value::{Rec, Val};


pub(crate) fn row() -> Rec {
    Rec::of(&[
        ("database_id", Val::Int(5)), ("object_id", Val::Int(101)), ("name", Val::Text("FK_child_parent".into())),
        ("constraint_schema",Val::Text("archive".into())),
        ("created_without_offset",Val::Text("2026-11-10T07:01:00.123".into())),
        ("modified_without_offset",Val::Text("2026-11-10T07:02:00.123".into())),
        ("parent_id",Val::Int(100)), ("parent_schema",Val::Text("dbo".into())), ("parent_table",Val::Text("Child".into())),
        ("parent_created_without_offset",Val::Text("2026-11-10T07:00:00.123".into())),
        ("referenced_id",Val::Int(99)), ("referenced_schema",Val::Text("dbo".into())), ("referenced_table",Val::Text("Parent".into())),
        ("referenced_created_without_offset",Val::Text("2026-11-10T06:59:00.123".into())),
        ("delete_action",Val::Int(1)), ("update_action",Val::Int(0)),
        ("is_disabled",Val::Int(1)), ("is_not_trusted",Val::Int(1)),
        ("is_not_for_replication",Val::Int(0)), ("is_system_named",Val::Int(0)),
        ("column_pairs",Val::Text(r#"[{"ordinal":1,"parent_column_id":2,"parent_column":"parent\u001fkey","referenced_column_id":1,"referenced_column":"first"},{"ordinal":2,"parent_column_id":1,"parent_column":"second","referenced_column_id":2,"referenced_column":"other"}]"#.into())),
    ])
}
