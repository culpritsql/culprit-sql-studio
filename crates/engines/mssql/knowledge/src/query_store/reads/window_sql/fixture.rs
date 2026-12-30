//! Query Store native row fixtures shared with transport integration tests.
use crate::row::{NativeRow, Val, replace};

pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("culprit_demo".into())),
        ("engine_edition", Val::Int(3)),
        ("page_server_read_availability", Val::Int(0)),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("native_identity_rows", Val::Int(0)),
        ("incarnation", Val::Null),
        ("physical_incarnation", Val::Null),
        ("window_clock", Val::Text("2020-01-01T07:00:00Z".into())),
        ("intervals_retained", Val::Int(1)),
        ("native_intervals", Val::Text("<intervals><interval id=\"1\" starts=\"2020-01-01T06:00:00Z\" ends=\"2020-01-01T07:00:00Z\"/></intervals>".into())),
        ("window_start", Val::Text("2020-01-01T06:00:00Z".into())),
        ("window_end", Val::Text("2020-01-01T07:00:00Z".into())),
        ("window_hours", Val::Float(1.0)),
        ("wait_stats_capture_mode_desc", Val::Text("ON".into())),
    ])
}

pub fn layout_row() -> NativeRow {
    NativeRow::of(&[
        ("engine_edition", Val::Int(3)),
        ("tempdb", Val::Int(0)),
        ("log_bytes", Val::Int(0)),
        ("waits", Val::Int(1)),
        ("variants", Val::Int(1)),
        ("page_server_read_availability", Val::Int(0)),
        ("replicas", Val::Int(0)),
        ("no_secondary", Val::Int(0)),
        ("actual_state_desc", Val::Text("READ_WRITE".into())),
    ])
}

pub fn azure_row() -> NativeRow {
    replace(
        &row(),
        &[
            ("engine_edition", Val::Int(5)),
            ("native_identity_rows", Val::Int(1)),
            ("incarnation", Val::Text("logical-database-guid".into())),
            ("physical_incarnation", Val::Text("physical-database-guid".into())),
        ],
    )
}

pub fn open_row(clock: &str, elapsed_seconds: f64) -> NativeRow {
    replace(
        &row(),
        &[
            ("window_clock", Val::Text(clock.into())),
            ("window_end", Val::Text(clock.into())),
            ("window_hours", Val::Float(elapsed_seconds / 3600.0)),
        ],
    )
}
