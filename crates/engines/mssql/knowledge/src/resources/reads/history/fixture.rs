use crate::reads::Answers;
use crate::row::{NativeRow, Val, replace};

pub mod readable_member;

/// When the recorded samples ended. The window that asks for them ends with the recording's clock.
pub const RECORDED_AT: [&str; 2] = ["2020-01-01T05:59:15Z", "2020-01-01T05:59:30Z"];

pub fn row(at: &str) -> NativeRow {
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

pub fn latest_row(at: &str) -> NativeRow {
    let sample = row(at);
    let mut fields = sample.columns().map(|(key, value)| (key, value.clone())).collect::<Vec<_>>();
    fields.push(("observed_at", Val::Text("2020-01-01T06:02:00Z".into())));
    NativeRow::of(&fields)
}

pub fn inventory_row() -> NativeRow {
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

pub fn window() -> crate::resources::reads::history::Window {
    crate::resources::reads::history::Window::new(
        "2020-01-01T06:00:00Z".parse().unwrap(),
        "2020-01-01T06:01:00Z".parse().unwrap(),
    )
    .unwrap()
}

/// One explicit native instance-pressure point; shared by helper and streamed-source behavioral controls.
pub fn instance_pressure_row() -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text("2026-11-18T12:00:00.0000000Z".into())),
        ("scheduler_population_rows", Val::Int(2)),
        ("scheduler_rows", Val::Int(2)),
        ("scheduler_invalid", Val::Int(0)),
        ("runnable_tasks", Val::Int(0)),
        ("worker_queue", Val::Int(0)),
        ("failed_worker_creations", Val::Int(0)),
        ("process_memory_rows", Val::Int(1)),
        ("process_memory_invalid", Val::Int(0)),
        ("process_physical_low", Val::Int(0)),
        ("process_virtual_low", Val::Int(0)),
        ("process_physical_used_kib", Val::Int(32768)),
        ("process_virtual_committed_kib", Val::Int(65536)),
        ("process_virtual_available_kib", Val::Int(131072)),
        ("system_memory_rows", Val::Int(1)),
        ("system_memory_invalid", Val::Int(0)),
        ("system_memory_low", Val::Int(0)),
        ("system_total_kib", Val::Int(1048576)),
        ("system_available_kib", Val::Int(524288)),
        ("grant_rows", Val::Int(0)),
        ("grant_waiters", Val::Int(0)),
        ("pending_io_rows", Val::Int(0)),
        ("pending_io_invalid", Val::Int(0)),
        ("os_pending_io", Val::Int(0)),
        ("completion_pending_io", Val::Int(0)),
        ("io_waiter_population_rows", Val::Int(0)),
        ("io_waiter_rows", Val::Int(0)),
        ("io_waiter_unknown_types", Val::Int(0)),
        ("io_waiter_unknown_durations", Val::Int(0)),
        ("longest_io_related_wait_ms", Val::Null),
    ])
}

/// What the view has at the recording's clock.
pub fn recorded_inventory() -> NativeRow {
    let [first, last] = RECORDED_AT;
    let times = [("available_until", "2020-01-01T06:00:00Z"), ("selected_first", first), ("selected_last", last)];
    replace(&inventory_row(), &times.map(|(name, at)| (name, Val::Text(at.into()))))
}

/// The two statements of a window.
pub fn window_of(inventory: NativeRow, samples: [NativeRow; 2]) -> Answers {
    vec![(&["AS retained_count"], vec![inventory]), (&["TOP (@P1) ", "AS sample_at"], samples.into())]
}

/// The history of a Hyperscale database that writes.
pub fn primary() -> Answers {
    window_of(recorded_inventory(), RECORDED_AT.map(|at| readable_member::sample(at, 0)))
}
