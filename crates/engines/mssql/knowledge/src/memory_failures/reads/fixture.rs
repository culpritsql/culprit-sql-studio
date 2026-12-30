//! One retained out-of-memory event, more of them than fit into an answer, and the platform row read before them.
use crate::{
    memory_failures::{NATIVE_OBJECT, NATIVE_ROWS},
    reads::Answers,
    row::{NativeRow, Val, replace},
};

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

/// A server that kept more than fit. It lists them in the order of its buffer, where the newest ones have taken the place of
/// the oldest. So it's asked for the first of them, then for the times of all, and then for the newest ones.
pub fn too_many() -> Answers {
    const KEPT: usize = 200;
    const BEGINS_AT: usize = 77;
    let time = |second: usize| Val::Text(format!("2026-11-13T05:{:02}:{:02}.003", second / 60, second % 60));
    let in_the_buffer = || (0..KEPT).map(|place| (place + BEGINS_AT) % KEPT);
    let event = |second| replace(&row(), &[("event_time", time(second))]);
    let newest = in_the_buffer().filter(|second| *second >= KEPT - NATIVE_ROWS).map(event).collect();
    let first = in_the_buffer().take(NATIVE_ROWS + 1).map(event).collect();
    let times = in_the_buffer().map(|second| NativeRow::of(&[("event_time", time(second))])).collect();
    vec![(&["WHERE event_time>="], newest), (&["oom_cause_desc"], first), (&[NATIVE_OBJECT], times)]
}
