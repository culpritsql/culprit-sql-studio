use crate::row::{NativeRow, Val};

pub fn options(edition: i64, partitioned: bool) -> NativeRow {
    NativeRow::of(&[
        ("engine_edition", Val::Int(edition)),
        ("tempdb", Val::Int(1)),
        ("log_bytes", Val::Int(1)),
        ("replicas", Val::Int(i64::from(partitioned))),
        ("waits", Val::Int(1)),
        ("metadata_visibility", Val::Int(1)),
        ("actual_state_desc", Val::Text("READ_WRITE".into())),
        ("query_capture_mode_desc", Val::Text("AUTO".into())),
        ("variants", Val::Int(1)),
        ("page_server_read_availability", Val::Int(0)),
        ("wait_stats_capture_mode_desc", Val::Text("ON".into())),
    ])
}
