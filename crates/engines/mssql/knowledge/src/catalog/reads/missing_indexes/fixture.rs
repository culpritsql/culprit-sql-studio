//! A missing-index request as the server answers it.
use crate::row::{NativeRow, Val};

pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("group_handle", Val::Int(7)),
        ("database_id", Val::Int(5)),
        ("object_id", Val::Int(100)),
        ("index_handle", Val::Int(8)),
        ("created_without_offset", Val::Text("2026-11-10T07:00:00.123".into())),
        ("last_seek", Val::Text("2026-11-10T07:01:00.123".into())),
        ("last_scan", Val::Null),
        ("schema_name", Val::Text("dbo".into())),
        ("table_name", Val::Text("Child".into())),
        ("equality_columns", Val::Text("[tenant]]id], [owner, name]".into())),
        ("inequality_columns", Val::Null),
        ("included_columns", Val::Text("[payload]".into())),
        ("user_seeks", Val::Int(2)),
        ("user_scans", Val::Int(0)),
        ("avg_total_user_cost", Val::Float(1.25)),
        ("avg_user_impact", Val::Float(85.0)),
        ("last_used", Val::Text("2026-11-10T07:00:00Z".into())),
    ])
}

/// A statement of the workload that asked for the index.
pub fn link() -> NativeRow {
    NativeRow::of(&[("group_handle", Val::Int(7)), ("query_hash", Val::Text("0x0123456789ABCDEF".into()))])
}
