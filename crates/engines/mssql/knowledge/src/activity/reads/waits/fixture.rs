//! One wait type's counters, as the server answers them.
use crate::row::{NativeRow, Val};

pub fn row(wait: &str, ms: i64) -> NativeRow {
    NativeRow::of(&[
        ("wait_type", Val::Text(wait.into())),
        ("waiting_tasks_count", Val::Int(3)),
        ("wait_time_ms", Val::Int(ms)),
        ("signal_wait_time_ms", Val::Int(2)),
        ("max_wait_time_ms", Val::Int(7)),
    ])
}
