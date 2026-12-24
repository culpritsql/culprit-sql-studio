//! One change feed session and its errors, as the server answers them.
use crate::row::{NativeRow, Val};

pub fn availability_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.200Z".into())),
        ("has_database_state", Val::Int(1)),
        ("has_database_performance_state", Val::Int(0)),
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
        ("batch_processing_phase", Val::Text("Aggregate".into())),
        ("duration", Val::Int(0)),
        ("error_count", Val::Int(1)),
        ("batch_start_lsn", Val::Text("0".into())),
        ("currently_processed_lsn", Val::Text("0".into())),
        ("batch_end_lsn", Val::Null),
        ("tran_count", Val::Int(9007199254740993)),
        ("currently_processed_commit_lsn", Val::Null),
        ("processed_commit", Val::Null),
        ("log_record_count", Val::Int(8)),
        ("schema_change_count", Val::Int(0)),
        ("command_count", Val::Null),
        ("latency", Val::Int(3)),
        ("empty_scan_count", Val::Int(2)),
        ("failed_sessions_count", Val::Int(1)),
    ])
}

pub fn error_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.600Z".into())),
        ("session_id", Val::Int(0)),
        ("source_task", Val::Int(5)),
        ("table_id", Val::Null),
        ("table_group_id", Val::Null),
        ("capture_phase_number", Val::Null),
        ("entered", Val::Text("2019-12-31T23:00:00.999".into())),
        ("error_number", Val::Int(2628)),
        ("error_severity", Val::Int(16)),
        ("error_state", Val::Int(1)),
        ("batch_start_lsn", Val::Text("0".into())),
        ("batch_end_lsn", Val::Text("0".into())),
        ("tran_begin_lsn", Val::Null),
        ("tran_commit_lsn", Val::Null),
        ("sequence_value", Val::Text("0".into())),
        ("command_id", Val::Null),
    ])
}
