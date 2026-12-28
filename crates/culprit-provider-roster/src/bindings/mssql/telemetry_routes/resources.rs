//! Composed SQL Server resource-history tests driven through the installed SQL Server binding.
pub(super) mod database;
mod managed_instance;
pub(super) mod pool;
mod readable_member;

use super::*;

pub(super) fn database_sample_row(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("sample_at", Val::Text(at.into())),
        ("engine_edition", Val::Int(5)),
        ("database_edition", Val::Text("General Purpose".into())),
        ("replica_id", Val::Null),
        ("replica_role", Val::Int(0)),
        ("avg_cpu_percent", Val::Float(0.0)),
        ("avg_data_io_percent", Val::Float(20.0)),
        ("avg_log_write_percent", Val::Float(90.0)),
        ("avg_memory_usage_percent", Val::Null),
        ("max_worker_percent", Val::Float(55.0)),
        ("max_session_percent", Val::Float(30.0)),
        ("xtp_storage_percent", Val::Float(0.0)),
        ("avg_instance_cpu_percent", Val::Float(70.0)),
        ("avg_instance_memory_percent", Val::Float(40.0)),
        ("cpu_limit", Val::Float(10.0)),
        ("dtu_limit", Val::Null),
    ])
}

pub(super) fn inventory_row() -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("available_from", Val::Text("2020-01-01T05:00:00Z".into())),
        ("available_until", Val::Text("2020-01-01T06:02:00Z".into())),
        ("selected_count", Val::Int(2)),
        ("retained_count", Val::Int(240)),
        ("replica_role", Val::Int(0)),
        ("selected_first", Val::Text("2020-01-01T06:00:15Z".into())),
        ("selected_last", Val::Text("2020-01-01T06:00:30Z".into())),
    ])
}
