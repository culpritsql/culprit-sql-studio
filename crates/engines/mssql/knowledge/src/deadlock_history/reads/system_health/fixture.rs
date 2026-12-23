use crate::row::{NativeRow, Val};

pub fn configuration() -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("event_session_id", Val::Int(1)),
        ("target_id", Val::Int(1)),
        ("target_package", Val::Text("package0".into())),
        ("file_path_type", Val::Text("nvarchar".into())),
        ("file_path_bytes", Val::Int(82)),
        ("file_path", Val::Text("/var/opt/mssql/log/system_health.xel".into())),
        ("max_file_size_mb", Val::Int(5)),
        ("max_rollover_files", Val::Int(4)),
    ])
}
