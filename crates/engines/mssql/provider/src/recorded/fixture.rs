//! Native catalog rows shared with the host capture fixture.
use crate::value::{Rec, Val};


pub(crate) fn row() -> Rec {
    Rec::of(&[
        ("database_id", Val::Int(5)),
        ("object_id", Val::Int(100)),
        ("schema_name", Val::Text("dbo".into())),
        ("name", Val::Text("orders".into())),
        ("native_type", Val::Text("U".into())),
        ("created_without_offset", Val::Text("2020-01-01T08:00:00.003".into())),
        ("modified_without_offset", Val::Text("2020-01-01T09:00:00.007".into())),
        ("parent_object_id", Val::Int(0)),
        ("parent_schema", Val::Null),
        ("parent_name", Val::Null),
        ("created", Val::Text("2020-01-01T06:00:00Z".into())),
        ("modified", Val::Text("2020-01-01T07:00:00Z".into())),
    ])
}
