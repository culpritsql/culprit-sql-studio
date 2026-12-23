use crate::row::{NativeRow, Val};

pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("confirmed", Val::Int(1)),
        ("session_id", Val::Text("42".into())),
        ("session_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("transaction_id", Val::Text("9007199254740993".into())),
        ("transaction_generation", Val::Text("2020-01-01T07:58:30.1533333".into())),
        ("native_observed_at", Val::Text("2020-01-01T08:00:00.1533333".into())),
        ("program_name", Val::Null),
        ("status", Val::Text("running".into())),
        ("log_record_count", Val::Int(0)),
        ("log_bytes_used", Val::Int(0)),
        ("begin_lsn", Val::Null),
        ("row_version_participant", Val::Int(1)),
        ("snapshot_isolation", Val::Int(1)),
        ("transaction_sequence_number", Val::Int(9_007_199_254_740_993)),
        ("versioning_age_seconds", Val::Int(30)),
    ])
}
