//! One memory clerk, as the server answers it.
use crate::row::{NativeRow, Val};

pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("type", Val::Text("CACHESTORE_SQLCP".into())),
        ("name", Val::Text("SQL Plans".into())),
        ("memory_node_id", Val::Int(0)),
        ("clerk_count", Val::Text("2".into())),
        ("pages_kb", Val::Text("9007199254740993".into())),
        ("virtual_memory_reserved_kb", Val::Text("1024".into())),
        ("virtual_memory_committed_kb", Val::Text("512".into())),
        ("awe_allocated_kb", Val::Text("0".into())),
        ("shared_memory_reserved_kb", Val::Null),
        ("shared_memory_committed_kb", Val::Text("0".into())),
        ("minimum_page_size_in_bytes", Val::Text("8192".into())),
        ("maximum_page_size_in_bytes", Val::Text("65536".into())),
        ("all_groups", Val::Int(1)),
    ])
}
