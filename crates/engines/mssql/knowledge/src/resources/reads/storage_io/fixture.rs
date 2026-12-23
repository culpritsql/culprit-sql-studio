use crate::row::{NativeRow, Val};

pub fn storage_io_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(2)),
        ("file_id", Val::Int(1)),
        ("database_name", Val::Text("shop".into())),
        ("file_name", Val::Text("shop_data".into())),
        ("native_type", Val::Text("0".into())),
        ("shared", Val::Int(0)),
        ("temporary", Val::Int(0)),
        ("cache", Val::Int(0)),
        ("engine_edition", Val::Int(3)),
        ("database_edition", Val::Null),
        ("replica_id", Val::Null),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("reads", Val::Int(10)),
        ("read_ms", Val::Int(40)),
        ("queued_read_ms", Val::Int(9_007_199_254_740_993)),
        ("read_bytes", Val::Int(9_007_199_254_740_993)),
        ("writes", Val::Int(900)),
        ("write_ms", Val::Int(1800)),
        ("queued_write_ms", Val::Int(0)),
        ("write_bytes", Val::Int(900)),
        ("size_on_disk_bytes", Val::Int(8192)),
        ("logical_pages", Val::Int(16)),
        ("maximum_pages", Val::Int(-1)),
        ("sample_ms", Val::Int(1000)),
    ])
}
