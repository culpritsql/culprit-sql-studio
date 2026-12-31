use crate::resources::schedulers::MSSQL_SCHEDULER_FIELDS;
use crate::row::{NativeRow, Val};

pub fn fixture_columns() -> Vec<crate::row::NativeRow> {
    crate::catalog::reads::native_counter_fields::fixture::all_columns(MSSQL_SCHEDULER_FIELDS)
}

pub fn schedulers_row() -> NativeRow {
    NativeRow::of(&[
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

/// All columns, as a server of today has them, and those that every version has, each with a scheduler that has a value in no
/// other one.
pub fn layouts() -> [(Vec<NativeRow>, NativeRow); 2] {
    let newer = MSSQL_SCHEDULER_FIELDS.iter().filter(|field| !field.required_column).map(|field| field.name);
    let newer: Vec<_> = newer.collect();
    let is_older = |column: &NativeRow| !newer.contains(&column.string("name").as_str());
    let older = fixture_columns().into_iter().filter(is_older).collect();
    let without: Vec<_> = newer.iter().map(|name| (*name, Val::Null)).collect();
    [(fixture_columns(), schedulers_row()), (older, crate::row::replace(&schedulers_row(), &without))]
}
