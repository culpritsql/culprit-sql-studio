//! One change data capture session and its errors, as the server answers them.
use crate::row::{NativeRow, Val};

pub fn status_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.200Z".into())),
        ("enabled", Val::Int(1)),
        ("has_permission", Val::Int(1)),
        ("scan_layout", Val::Int(1)),
        ("error_layout", Val::Int(1)),
    ])
}

pub fn scan_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.400Z".into())),
        ("session_id", Val::Int(0)),
        ("started", Val::Text("2019-12-31T23:00:00".into())),
        ("ended", Val::Null),
        ("scan_phase", Val::Text("Aggregate".into())),
        ("duration", Val::Int(0)),
        ("error_count", Val::Int(1)),
        ("tran_count", Val::Int(2)),
        ("log_record_count", Val::Int(8)),
        ("command_count", Val::Null),
        ("failed_sessions_count", Val::Int(1)),
        ("latency", Val::Int(0)),
        ("last_commit", Val::Null),
        ("last_cdc_commit", Val::Null),
        ("start_lsn", Val::Text("0".into())),
        ("current_lsn", Val::Text("0".into())),
        ("end_lsn", Val::Null),
    ])
}

pub fn error_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.600Z".into())),
        ("session_id", Val::Int(7)),
        ("phase_number", Val::Int(2)),
        ("entered", Val::Text("2019-12-31T23:00:00.999".into())),
        ("error_number", Val::Int(2628)),
        ("error_severity", Val::Int(16)),
        ("error_state", Val::Int(1)),
        ("start_lsn", Val::Text("00000016:00000058:0001".into())),
        ("begin_lsn", Val::Null),
        ("sequence_value", Val::Text("0".into())),
    ])
}
