//! Scripted native columns used by decoder tests and the sealed pool capture fixture.
use crate::value::{Rec, Val};

pub(crate) fn performance_row() -> Rec {
    Rec::of(&[
        ("counter_observed_at", Val::Text("2020-01-01T12:00:00.5Z".into())),
        ("engine_edition", Val::Int(3)),
        ("database_edition", Val::Null),
        ("replica_id", Val::Null),
        ("native_object", Val::Text("SQLServer:SQL Statistics".into())),
        ("native_name", Val::Text("Batch Requests/sec".into())),
        ("native_instance", Val::Text("".into())),
        ("native_type", Val::Int(272_696_576)),
        ("value", Val::Int(9_007_199_254_740_993)),
    ])
}

pub(crate) fn instance_row(at: &str) -> Rec {
    let mut values = performance_row()
        .columns()
        .map(|(key, value)| (key.to_owned(), value.clone()))
        .collect::<std::collections::BTreeMap<_, _>>();
    for row in [crate::instance::test_support::metadata(), crate::instance::test_support::epoch(100)] {
        values.extend(row.columns().map(|(key, value)| (key.to_owned(), value.clone())));
    }
    for column in ["observed_at", "counter_observed_at"] {
        values.insert(column.into(), Val::Text(at.into()));
    }
    for column in ["rg_group_id", "rg_pool_id", "rg_name", "rg_statistics_started_without_offset"] {
        values.insert(column.into(), Val::Null);
    }
    Rec::of(&values.iter().map(|(key, value)| (key.as_str(), value.clone())).collect::<Vec<_>>())
}

pub(crate) fn storage_io_row() -> Rec {
    Rec::of(&[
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

pub(crate) fn memory_clerks_row() -> Rec {
    Rec::of(&[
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
    ])
}

pub(crate) fn schedulers_row() -> Rec {
    Rec::of(&[
        ("scheduler_id", Val::Int(0)),
        ("parent_node_id", Val::Int(3)),
        ("cpu_id", Val::Int(6)),
        ("status", Val::Text("VISIBLE ONLINE".into())),
        ("is_online", Val::Bool(true)),
        ("is_idle", Val::Bool(false)),
        ("failed_to_create_worker", Val::Null),
        ("current_tasks_count", Val::Int(8)),
        ("runnable_tasks_count", Val::Int(3)),
        ("current_workers_count", Val::Int(12)),
        ("active_workers_count", Val::Int(6)),
        ("work_queue_count", Val::Int(9_007_199_254_740_993)),
        ("pending_disk_io_count", Val::Int(0)),
        ("preemptive_switches_count", Val::Int(72)),
        ("context_switches_count", Val::Int(140)),
        ("idle_switches_count", Val::Int(12)),
        ("load_factor", Val::Int(9)),
        ("yield_count", Val::Int(160)),
        ("last_timer_activity", Val::Int(402101)),
        ("total_cpu_usage_ms", Val::Int(512)),
        ("total_scheduler_delay_ms", Val::Int(2)),
        ("ideal_workers_limit", Val::Int(14)),
        ("queued_disk_io_count", Val::Int(1)),
        ("total_enqueued_tasks", Val::Int(11)),
        ("total_signal_time", Val::Int(6)),
        ("total_waits_completed", Val::Int(3)),
        ("total_completed_tasks", Val::Int(3)),
        ("spinlock_wait_time_ms", Val::Int(0)),
        ("spinlock_max_wait_time_ms", Val::Int(0)),
        ("spinlock_wait_count", Val::Int(0)),
    ])
}

pub(crate) fn compilation_row() -> Rec {
    Rec::of(&[
        ("query_id", Val::Int(3)),
        ("context_settings_id", Val::Int(5)),
        ("object_id", Val::Int(0)),
        ("query_hash", Val::Text("0123456789ABCDEF".into())),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:00.1533333Z".into())),
        ("count_compiles", Val::Int(9_007_199_254_740_993)),
        ("avg_compile_duration", Val::Float(1500.5)),
        ("last_compile_duration", Val::Int(4300)),
        ("avg_bind_duration", Val::Float(250.5)),
        ("last_bind_duration", Val::Int(128)),
        ("avg_bind_cpu_time", Val::Float(125.5)),
        ("last_bind_cpu_time", Val::Int(64)),
        ("avg_optimize_duration", Val::Float(1000.25)),
        ("last_optimize_duration", Val::Int(2800)),
        ("avg_optimize_cpu_time", Val::Float(500.125)),
        ("last_optimize_cpu_time", Val::Int(900)),
        ("avg_compile_memory_kb", Val::Float(4096.5)),
        ("last_compile_memory_kb", Val::Int(8192)),
        ("max_compile_memory_kb", Val::Int(16384)),
        ("last_compile", Val::Text("2020-01-01T06:01:00Z".into())),
        ("compiling_s", Val::Int(60)),
    ])
}
