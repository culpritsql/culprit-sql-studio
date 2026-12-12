//! Native catalog rows shared with the host capture fixture.
use crate::value::{Rec, Val};


pub(crate) fn row() -> Rec {
    Rec::of(&[
        ("database_id", Val::Int(5)),
        ("object_id", Val::Int(200)),
        ("parent_id", Val::Int(100)),
        ("created_without_offset", Val::Text("2026-11-10T09:00:00.003".into())),
        ("modified_without_offset", Val::Text("2026-11-10T10:00:00.007".into())),
        ("parent_created_without_offset", Val::Text("2026-11-10T08:00:00.003".into())),
        ("schema_name", Val::Text("dbo".into())),
        ("name", Val::Text("tenant:audit".into())),
        ("parent_schema", Val::Text("dbo".into())),
        ("parent_name", Val::Text("items".into())),
        ("parent_type", Val::Text("U".into())),
        ("native_type", Val::Text("TR".into())),
        ("is_disabled", Val::Int(0)),
        ("is_instead_of_trigger", Val::Int(0)),
        ("is_not_for_replication", Val::Int(1)),
        ("insert_event", Val::Int(1)),
        ("delete_event", Val::Int(0)),
        ("update_event", Val::Int(1)),
    ])
}
