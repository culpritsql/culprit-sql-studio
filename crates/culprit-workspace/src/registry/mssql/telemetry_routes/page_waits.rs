//! Composed SQL Server page-wait tests driven through the installed SQL Server binding.
mod basic;
mod holders;
mod writers;

use super::*;
use std::collections::BTreeSet;

const TASK_FIELDS: &[&str] = &[
    "task_address",
    "task_session_id",
    "task_request_id",
    "task_execution_context_id",
    "task_wait_type",
    "task_wait_duration_ms",
    "task_resource_description",
    "task_resource_address",
    "task_blocking_address",
    "task_blocking_session_id",
    "task_blocking_execution_context_id",
];

const HEADER_NATIVE_FIELDS: &[&str] = &[
    "database_id",
    "file_id",
    "page_id",
    "page_header_version",
    "page_type",
    "page_level",
    "object_id",
    "index_id",
    "partition_id",
    "alloc_unit_id",
    "page_lsn",
    "next_page_file_id",
    "next_page_page_id",
];

const INDEX_COUNTERS: &[&str] = &[
    "leaf_ghost_count",
    "nonleaf_insert_count",
    "nonleaf_delete_count",
    "nonleaf_update_count",
    "leaf_page_merge_count",
    "nonleaf_page_merge_count",
    "lob_fetch_in_pages",
    "lob_fetch_in_bytes",
    "lob_orphan_create_count",
    "lob_orphan_insert_count",
    "row_overflow_fetch_in_pages",
    "row_overflow_fetch_in_bytes",
    "column_value_push_off_row_count",
    "column_value_pull_in_row_count",
    "row_lock_count",
    "page_lock_count",
    "page_compression_attempt_count",
    "page_compression_success_count",
    "version_generated_inrow",
    "version_generated_offrow",
    "ghost_version_inrow",
    "ghost_version_offrow",
    "insert_over_ghost_version_inrow",
    "insert_over_ghost_version_offrow",
    "compaction_attempt_count",
    "compaction_complete_count",
    "compaction_skip_count",
    "compaction_ineligible_count",
    "compaction_failure_count",
    "compaction_row_move_count",
    "compaction_page_deallocation_count",
    "leaf_insert_count",
    "leaf_update_count",
    "leaf_delete_count",
    "leaf_allocation_count",
    "nonleaf_allocation_count",
    "range_scan_count",
    "singleton_lookup_count",
    "forwarded_fetch_count",
    "row_lock_wait_count",
    "row_lock_wait_in_ms",
    "page_lock_wait_count",
    "page_lock_wait_in_ms",
    "page_latch_wait_count",
    "page_latch_wait_in_ms",
    "page_io_latch_wait_count",
    "page_io_latch_wait_in_ms",
    "tree_page_latch_wait_count",
    "tree_page_latch_wait_in_ms",
    "tree_page_io_latch_wait_count",
    "tree_page_io_latch_wait_in_ms",
    "index_lock_promotion_count",
    "index_lock_promotion_attempt_count",
];

pub(super) fn native_val<'a>(row: &'a NativeRow, name: &str) -> &'a Val {
    row.columns().find(|(key, _)| *key == name).map(|(_, value)| value).unwrap()
}

pub(super) fn merge_rows(base: &NativeRow, extra: &NativeRow, overrides: &[(&str, Val)]) -> NativeRow {
    let mut values: Vec<(String, Val)> = base.columns().map(|(k, v)| (k.to_owned(), v.clone())).collect();
    for (name, value) in extra
        .columns()
        .map(|(k, v)| (k.to_owned(), v.clone()))
        .chain(overrides.iter().map(|(k, v)| ((*k).to_owned(), v.clone())))
    {
        if let Some((_, existing)) = values.iter_mut().find(|(key, _)| key == &name) {
            *existing = value;
        } else {
            values.push((name, value));
        }
    }
    let refs: Vec<(&str, Val)> = values.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    NativeRow::of(&refs)
}

pub(super) fn page_context(edition: i64) -> NativeRow {
    let base = database_context(edition);
    let mut values: Vec<(String, Val)> = base.columns().map(|(k, v)| (k.to_owned(), v.clone())).collect();
    values.extend([
        ("page_info_available".into(), Val::Int(1)),
        ("page_permission".into(), Val::Int(1)),
        ("task_visibility".into(), Val::Bool(true)),
    ]);
    let refs: Vec<(&str, Val)> = values.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    replace(&NativeRow::of(&refs), &[("session_id", Val::Null)])
}

pub(super) fn page_wait_row(session: i64, wait_type: &str, address: &str) -> NativeRow {
    let base = replace(
        &activity_metadata_row(session),
        &[
            ("wait_type", Val::Text(wait_type.into())),
            ("wait_resource", Val::Text(address.into())),
            ("elapsed_ms", Val::Int(1)),
            ("wait_ms", Val::Int(1)),
            ("blocking_session_id", Val::Int(-5)),
            ("blocker_generation", Val::Null),
        ],
    );
    let mut fields: Vec<(String, Val)> = base.columns().map(|(k, v)| (k.to_owned(), v.clone())).collect();
    fields.extend(TASK_FIELDS.iter().map(|name| ((*name).to_owned(), Val::Null)));
    fields.push(("task_visibility".into(), Val::Bool(true)));
    let refs: Vec<(&str, Val)> = fields.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    NativeRow::of(&refs)
}

pub(super) fn participant_row(ordinal: usize, row: &NativeRow) -> NativeRow {
    let mut values = vec![
        ("ordinal", Val::Int(ordinal as i64)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("checked_plan_handle", Val::Text("CD".repeat(64))),
        ("checked_plan_hash", Val::Text("FEDCBA9876543210".into())),
    ];
    for (output, input) in [
        ("checked_session_id", "session_id"),
        ("checked_session_generation", "session_generation"),
        ("checked_request_id", "request_id"),
        ("checked_request_generation", "request_generation"),
        ("checked_sql_handle", "sql_handle"),
        ("checked_begin", "statement_start"),
        ("checked_end", "statement_end"),
        ("checked_database_id", "request_database_id"),
        ("checked_wait_type", "wait_type"),
        ("checked_wait_resource", "wait_resource"),
        ("checked_query_hash", "query_hash"),
    ] {
        values.push((output, native_val(row, input).clone()));
    }
    NativeRow::of(&values)
}

pub(super) fn header_row(ordinal: usize, page: i64) -> NativeRow {
    let mut values: Vec<(&str, Val)> = HEADER_NATIVE_FIELDS.iter().map(|name| (*name, Val::Null)).collect();
    values.extend([
        ("ordinal", Val::Int(ordinal as i64)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("target_database_id", Val::Int(7)),
        ("target_file_id", Val::Int(1)),
        ("target_page_id", Val::Int(page)),
        ("file_guid", Val::Text("native-file-guid".into())),
        ("file_create_lsn", Val::Text("0".into())),
        ("file_type", Val::Int(0)),
        ("file_state", Val::Int(0)),
        ("catalog_object_id", Val::Int(9_007_199)),
        ("schema_name", Val::Text("dbo".into())),
        ("object_name", Val::Text("orders".into())),
        ("object_created_without_offset", Val::Text("2019-02-01T04:00:00".into())),
        ("object_modified_without_offset", Val::Text("2019-03-01T04:00:00".into())),
        ("catalog_index_id", Val::Int(1)),
        ("index_name", Val::Text("PK_orders".into())),
        ("index_type", Val::Int(1)),
        ("catalog_partition_id", Val::Int(9_007_199_254_740_993)),
        ("catalog_partition_number", Val::Null),
        ("catalog_hobt_id", Val::Int(9_007_199_254_740_994)),
    ]);
    replace(
        &NativeRow::of(&values),
        &[
            ("database_id", Val::Int(7)),
            ("file_id", Val::Int(1)),
            ("page_id", Val::Int(page)),
            ("page_header_version", Val::Int(1)),
            ("page_type", Val::Int(1)),
            ("page_level", Val::Int(0)),
            ("object_id", Val::Int(9_007_199)),
            ("index_id", Val::Int(1)),
            ("partition_id", Val::Int(9_007_199_254_740_993)),
            ("alloc_unit_id", Val::Int(9_007_199_254_740_995)),
            ("page_lsn", Val::Text("00000001:00000002:0003".into())),
            ("next_page_file_id", Val::Int(0)),
            ("next_page_page_id", Val::Int(0)),
        ],
    )
}

pub(super) fn healthy_resources() -> NativeRow {
    NativeRow::of(&[
        ("sample_at", Val::Text("2020-01-01T05:59:59Z".into())),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("engine_edition", Val::Int(5)),
        ("database_edition", Val::Text("General Purpose".into())),
        ("replica_id", Val::Null),
        ("replica_role", Val::Int(0)),
        ("avg_cpu_percent", Val::Float(0.0)),
        ("avg_data_io_percent", Val::Float(0.0)),
        ("avg_log_write_percent", Val::Float(0.0)),
        ("avg_memory_usage_percent", Val::Null),
        ("max_worker_percent", Val::Float(0.0)),
        ("max_session_percent", Val::Float(30.0)),
        ("xtp_storage_percent", Val::Float(0.0)),
        ("avg_instance_cpu_percent", Val::Float(0.0)),
        ("avg_instance_memory_percent", Val::Float(40.0)),
        ("cpu_limit", Val::Float(10.0)),
        ("dtu_limit", Val::Null),
    ])
}

pub(super) fn sql_details(id: i64, sql: &str) -> NativeRow {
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

pub(super) fn successful_replies(rows: Vec<NativeRow>) -> Replies {
    let participants: Vec<_> = rows.iter().enumerate().map(|(index, row)| participant_row(index, row)).collect();
    let pages: BTreeSet<i64> = rows
        .iter()
        .filter_map(|row| match native_val(row, "wait_resource") {
            Val::Text(text) => text.split(':').nth(2).and_then(|page| page.parse::<i64>().ok()),
            _ => None,
        })
        .collect();
    let headers: Vec<_> = pages.iter().enumerate().map(|(ordinal, page)| header_row(ordinal, *page)).collect();
    let texts: Vec<_> = rows
        .iter()
        .map(|row| {
            let Val::Int(id) = native_val(row, "session_id") else { panic!("session_id") };
            sql_details(*id, "SELECT * FROM dbo.orders WHERE value=N'private-page-canary'")
        })
        .collect();
    vec![
        Ok(vec![azure_platform()]),
        Ok(vec![page_context(5)]),
        Ok(rows),
        Ok(participants.clone()),
        Ok(vec![healthy_resources()]),
        Ok(headers.clone()),
        Ok(texts),
        Ok(vec![healthy_resources()]),
        Ok(headers),
        Ok(participants),
        Ok(vec![page_context(5)]),
    ]
}

pub(super) fn index_operations_layout() -> NativeRow {
    let mut columns: Vec<(&str, Val)> = INDEX_COUNTERS
        .iter()
        .copied()
        .chain(["database_id", "object_id", "index_id", "partition_number", "hobt_id"])
        .map(|name| (name, Val::Int(1)))
        .collect();
    columns.extend([("metadata_visibility", Val::Int(1)), ("sequential_option", Val::Int(1))]);
    NativeRow::of(&columns)
}

pub(super) fn index_operations_point() -> NativeRow {
    let mut columns: Vec<(&str, Val)> = INDEX_COUNTERS.iter().map(|name| (*name, Val::Int(0))).collect();
    columns.extend([
        ("database_id", Val::Int(7)),
        ("object_id", Val::Int(9_007_199)),
        ("index_id", Val::Int(1)),
        ("partition_number", Val::Int(1)),
        ("hobt_id", Val::Null),
        ("schema_name", Val::Text("dbo".into())),
        ("object_name", Val::Text("orders".into())),
        ("index_name", Val::Text("PK_orders".into())),
        ("object_type", Val::Text("U".into())),
        ("engine_internal", Val::Int(0)),
        ("leading_identity", Val::Int(0)),
        ("leading_default", Val::Text("(NEXT VALUE FOR [dbo].[ids])".into())),
        ("optimize_sequential", Val::Null),
        ("target_ordinal", Val::Int(0)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("catalog_partition_id", Val::Int(9_007_199_254_740_993)),
        ("catalog_hobt_id", Val::Int(9_007_199_254_740_994)),
        ("catalog_index_type", Val::Int(1)),
        ("object_created_without_offset", Val::Text("2019-02-01T04:00:00".into())),
        ("object_modified_without_offset", Val::Text("2019-03-01T04:00:00".into())),
    ]);
    replace(
        &NativeRow::of(&columns),
        &[
            ("page_latch_wait_count", Val::Int(3)),
            ("page_latch_wait_in_ms", Val::Int(9_007_199_254_740_993)),
            ("page_io_latch_wait_count", Val::Null),
        ],
    )
}

pub(super) fn index_operations_replies(rows: Vec<NativeRow>) -> Replies {
    let mut replies = successful_replies(rows);
    let headers: Vec<_> = replies[5]
        .as_ref()
        .unwrap()
        .iter()
        .map(|row| replace(row, &[("catalog_partition_number", Val::Int(1))]))
        .collect();
    replies[5] = Ok(headers.clone());
    replies[8] = Ok(headers);
    replies.insert(7, Ok(vec![index_operations_layout()]));
    replies.insert(9, Ok(vec![index_operations_point()]));
    replies
}

pub(super) async fn wait_focus() -> ActivityWaitFocus {
    let (_, participant) = activity_focus(
        page_wait_row(42, "PAGELATCH_EX", "7:1:4144"),
        "original-page-wait",
        b"original page-wait manifest",
    )
    .await;
    let resource = participant.original.wait.as_ref().unwrap().identified_resources[0].clone();
    let focus = ActivityWaitFocus { participant, resource };
    assert!(focus.is_valid());
    focus
}
