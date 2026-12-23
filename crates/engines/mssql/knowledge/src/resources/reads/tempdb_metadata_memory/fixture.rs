//! Whether tempdb keeps its metadata in memory, and one consumer of that memory, as the server answers them.
use crate::row::{NativeRow, Val};

pub fn layout_row() -> NativeRow {
    NativeRow::of(&[
        ("metadata_enabled", Val::Int(1)),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("database_id", Val::Int(2)),
        ("database_created", Val::Text("2020-01-01T08:00:00.003".into())),
        ("permission", Val::Int(1)),
        ("metadata_visible", Val::Int(1)),
        ("columns_present", Val::Int(6)),
    ])
}

pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("metadata_enabled", Val::Int(1)),
        ("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into())),
        ("database_id", Val::Int(2)),
        ("database_created", Val::Text("2020-01-01T08:00:00.003".into())),
        ("memory_consumer_id", Val::Int(42)),
        ("memory_consumer_type", Val::Int(2)),
        ("memory_consumer_type_desc", Val::Text("VARHEAP".into())),
        ("memory_consumer_desc", Val::Text("Transaction".into())),
        ("allocated_bytes", Val::Int(8192)),
        ("used_bytes", Val::Int(4096)),
    ])
}
