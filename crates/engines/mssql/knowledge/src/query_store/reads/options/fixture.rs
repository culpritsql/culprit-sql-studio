use crate::query_store::options::fields;
use crate::row::{NativeRow, Val, replace};

pub fn row(wait_capture: bool, capture_policy: bool) -> NativeRow {
    let layout = crate::query_store::reads::history::fixture::options(3, false);
    let mut columns = layout
        .columns()
        .filter(|(name, _)| !fields().any(|(field, _)| field == *name))
        .map(|(name, value)| (name, value.clone()))
        .collect::<Vec<_>>();
    columns.extend([
        ("desired_state", Val::Int(2)),
        ("desired_state_desc", Val::Text("READ_WRITE".into())),
        ("actual_state", Val::Int(1)),
        ("actual_state_desc", Val::Text("READ_ONLY".into())),
        ("readonly_reason", Val::Int(65544)),
        ("current_storage_size_mb", Val::Int(9_007_199_254_740_993)),
        ("flush_interval_seconds", Val::Int(900)),
        ("interval_length_minutes", Val::Int(60)),
        ("max_storage_size_mb", Val::Int(2048)),
        ("stale_query_threshold_days", Val::Int(30)),
        ("max_plans_per_query", Val::Int(0)),
        ("query_capture_mode", Val::Int(2)),
        ("query_capture_mode_desc", Val::Text("AUTO".into())),
        ("size_based_cleanup_mode", Val::Int(1)),
        ("size_based_cleanup_mode_desc", Val::Text("AUTO".into())),
        ("wait_stats_capture_mode", if wait_capture { Val::Int(1) } else { Val::Null }),
        ("wait_stats_capture_mode_desc", if wait_capture { Val::Text("ON".into()) } else { Val::Null }),
        ("capture_policy_execution_count", if capture_policy { Val::Int(30) } else { Val::Null }),
        ("capture_policy_total_compile_cpu_time_ms", if capture_policy { Val::Int(1000) } else { Val::Null }),
        ("capture_policy_total_execution_cpu_time_ms", if capture_policy { Val::Int(100) } else { Val::Null }),
        ("capture_policy_stale_threshold_hours", if capture_policy { Val::Int(24) } else { Val::Null }),
    ]);
    replace(&NativeRow::of(&columns), &[("waits", Val::Int(i64::from(wait_capture)))])
}
