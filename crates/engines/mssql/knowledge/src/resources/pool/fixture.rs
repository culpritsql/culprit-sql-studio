//! The elastic pool member a reader is connected to.
use crate::row::{NativeRow, Val};

pub fn identity_row() -> NativeRow {
    NativeRow::of(&[
        ("server_name", Val::Text("fixture-server".into())),
        ("database_name", Val::Text("fixture-db".into())),
        ("elastic_pool_visibility", Val::Int(0)),
        ("pool_name", Val::Text("fixture-pool".into())),
        ("incarnation", Val::Text("logical-member".into())),
        ("physical_incarnation", Val::Text("physical-member".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("cpu_limit", Val::Float(4.0)),
        ("dtu_limit", Val::Null),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
    ])
}
