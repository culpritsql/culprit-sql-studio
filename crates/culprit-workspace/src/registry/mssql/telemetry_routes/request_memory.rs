//! Composed SQL Server request-memory tests driven through the installed SQL Server binding.
mod admission;
mod basic;
mod explain;
mod focused;
pub(super) mod output;
mod profile;

use super::*;

pub(super) fn grant_columns() -> Vec<NativeRow> {
    [
        "requested_memory_kb",
        "required_memory_kb",
        "granted_memory_kb",
        "used_memory_kb",
        "max_used_memory_kb",
        "ideal_memory_kb",
        "wait_time_ms",
        "timeout_sec",
        "dop",
        "reserved_worker_count",
        "used_worker_count",
        "max_used_worker_count",
        "queue_id",
        "wait_order",
        "is_next_candidate",
        "is_small",
        "query_cost",
        "resource.pool_id",
        "resource.resource_semaphore_id",
        "resource.available_memory_kb",
        "resource.granted_memory_kb",
        "resource.grantee_count",
        "resource.waiter_count",
    ]
    .into_iter()
    .map(|name| NativeRow::of(&[("name", Val::Text(name.into()))]))
    .collect()
}

pub(super) fn grant_row() -> NativeRow {
    let base = activity_metadata_row(42);
    let mut values: Vec<(String, Val)> = base.columns().map(|(key, value)| (key.to_owned(), value.clone())).collect();
    for (name, value) in [
        ("grant_session_id", Val::Int(42)),
        ("grant_request_id", Val::Int(0)),
        ("grant_requested_without_offset", Val::Text("2020-01-01T07:58:01".into())),
        ("grant_granted_without_offset", Val::Text("2020-01-01T07:58:01.003".into())),
        ("grant_sql_handle", Val::Text("AB".repeat(64))),
        ("grant_plan_handle", Val::Text("CD".repeat(64))),
        ("request_plan_handle", Val::Text("CD".repeat(64))),
        ("grant_pool_id", Val::Int(2)),
        ("grant_group_id", Val::Int(7)),
        ("grant_semaphore_id", Val::Int(0)),
        ("grant_requested_memory_kb", Val::Int(9_007_199_254_740_993)),
        ("grant_required_memory_kb", Val::Int(64)),
        ("grant_granted_memory_kb", Val::Int(65_536)),
        ("grant_used_memory_kb", Val::Int(0)),
        ("grant_max_used_memory_kb", Val::Int(8192)),
        ("grant_ideal_memory_kb", Val::Null),
        ("grant_wait_time_ms", Val::Null),
        ("grant_timeout_sec", Val::Int(25)),
        ("grant_dop", Val::Int(1)),
        ("grant_reserved_worker_count", Val::Int(1)),
        ("grant_used_worker_count", Val::Int(1)),
        ("grant_max_used_worker_count", Val::Int(1)),
        ("grant_queue_id", Val::Null),
        ("grant_wait_order", Val::Null),
        ("grant_is_next_candidate", Val::Null),
        ("grant_is_small", Val::Int(0)),
        ("grant_query_cost", Val::Float(1.25)),
        ("resource_pool_id", Val::Null),
        ("resource_resource_semaphore_id", Val::Null),
        ("resource_available_memory_kb", Val::Null),
        ("resource_granted_memory_kb", Val::Null),
        ("resource_grantee_count", Val::Null),
        ("resource_waiter_count", Val::Null),
    ] {
        values.push((name.into(), value));
    }
    let refs: Vec<(&str, Val)> = values.iter().map(|(key, value)| (key.as_str(), value.clone())).collect();
    NativeRow::of(&refs)
}

pub(super) fn statement_details(id: i64, sql: &str) -> NativeRow {
    NativeRow::of(&[
        ("session_id", Val::Int(id)),
        ("session_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("request_id", Val::Int(0)),
        ("request_generation", Val::Text("2020-01-01T07:58:00.3066667".into())),
        ("matched", Val::Int(1)),
        ("encrypted", Val::Bool(false)),
        ("source_bytes", Val::Int((sql.encode_utf16().count() * 2) as i64)),
        ("payload", Val::Text(sql.into())),
    ])
}

pub(super) fn grant_replies(rows: Vec<NativeRow>, enrich: bool) -> Replies {
    let mut values = vec![Ok(vec![azure_platform()]), Ok(vec![database_context(5)]), Ok(grant_columns()), Ok(rows)];
    if enrich {
        values.push(Ok(vec![statement_details(42, "SELECT * FROM dbo.orders WHERE id=42")]));
    }
    values.push(Ok(vec![database_context(5)]));
    values
}
