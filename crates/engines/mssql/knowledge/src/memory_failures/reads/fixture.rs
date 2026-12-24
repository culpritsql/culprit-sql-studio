//! One retained out-of-memory event, and the platform row read before it.
use crate::row::{NativeRow, Val};

pub fn platform(edition: i64) -> NativeRow {
    NativeRow::of(&[("edition", Val::Int(edition))])
}

pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("event_time", Val::Text("2026-11-13T05:13:01.003".into())),
        ("oom_cause", Val::Int(11)),
        ("oom_cause_desc", Val::Text("QUERY_MEMORY_GRANTS".into())),
        ("oom_factor", Val::Int(10)),
        ("oom_factor_desc", Val::Text("QUERY_MEM_QUEUE".into())),
        ("available_physical_memory_mb", Val::Int(0)),
        ("process_memory_usage_mb", Val::Int(1024)),
        ("non_sos_memory_usage_mb", Val::Int(12)),
        ("committed_memory_target_mb", Val::Int(900)),
        ("committed_memory_mb", Val::Int(950)),
        ("allocation_potential_memory_mb", Val::Int(-50)),
        ("initial_job_object_memory_limit_mb", Val::Null),
        ("current_job_object_memory_limit_mb", Val::Int(1200)),
        ("possible_non_sos_leaked_memory_mb", Val::Null),
        ("oom_resource_pools", Val::Null),
        (
            "top_memory_clerks",
            Val::Text("[{\"clerk_type_name\":\"CACHESTORE_SQLCP\",\"future\":9007199254740993}]".into()),
        ),
        ("top_resource_pools", Val::Text("null".into())),
        ("possible_leaked_memory_clerks", Val::Text("{broken".into())),
    ])
}
