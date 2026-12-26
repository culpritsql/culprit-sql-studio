//! Scripted native SQL Server rows shared across composed state-capture tests.

use culprit_mssql::resources::numa_nodes::NumaNodeRead;

use super::super::*;
use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_mssql::{
    resources::{
        native_fields::MssqlNativeFieldKind, numa_nodes::MssqlNumaNodeKind, schedulers::MSSQL_SCHEDULER_FIELDS,
    },
    row::{NativeRow, Val},
};
pub(super) use culprit_mssql_provider::native_test_support::scripted::{pool_pressure, pool_process_start};
use culprit_portable_roster::engine_ids;
use culprit_protocol::CollectionSubject;

pub(super) const DATABASE_GUID: &str = "10000000-0000-0000-0000-000000000001";
pub(super) const FORK_GUID: &str = "30000000-0000-0000-0000-000000000003";
pub(super) const PHYSICAL_GUID: &str = "40000000-0000-0000-0000-000000000004";
pub(super) const FILE_GUID: &str = "50000000-0000-0000-0000-000000000005";

pub(super) fn extend(row: &NativeRow, fields: &[(&str, Val)]) -> NativeRow {
    let mut values =
        row.columns().map(|(key, value)| (key.to_owned(), value.clone())).collect::<std::collections::BTreeMap<_, _>>();
    values.extend(fields.iter().map(|(key, value)| (key.to_string(), value.clone())));
    NativeRow::of(&values.iter().map(|(key, value)| (key.as_str(), value.clone())).collect::<Vec<_>>())
}

pub(super) fn edition(value: i64) -> NativeRow {
    NativeRow::of(&[("edition", Val::Int(value))])
}

pub(super) fn clock(metadata: bool, at: &str) -> NativeRow {
    NativeRow::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(i64::from(metadata)))])
}

pub(super) fn azure_identity() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("sample".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}

pub(super) fn azure_pressure(high: bool) -> NativeRow {
    NativeRow::of(&[
        ("sample_at", Val::Text("2020-01-01T06:01:30Z".into())),
        ("engine_edition", Val::Int(5)),
        ("database_edition", Val::Text("General Purpose".into())),
        ("replica_id", Val::Null),
        ("replica_role", Val::Int(0)),
        ("avg_cpu_percent", Val::Float(0.0)),
        ("avg_data_io_percent", Val::Float(10.0)),
        ("avg_log_write_percent", Val::Float(10.0)),
        ("avg_memory_usage_percent", Val::Null),
        ("max_worker_percent", Val::Float(10.0)),
        ("max_session_percent", Val::Float(30.0)),
        ("xtp_storage_percent", Val::Float(0.0)),
        ("avg_instance_cpu_percent", Val::Float(if high { 90.0 } else { 10.0 })),
        ("avg_instance_memory_percent", Val::Float(40.0)),
        ("cpu_limit", Val::Float(10.0)),
        ("dtu_limit", Val::Null),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
    ])
}

pub(in super::super) fn instance_subject() -> CollectionSubject {
    CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
            native: NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance"),
        },
    }
}

pub(in super::super) fn pool_subject() -> CollectionSubject {
    CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: engine_ids::MSSQL,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("fixture-server").qualified("kind", "azure-sql-logical-server"),
            native: NativeIdentity::new("fixture-pool"),
        },
    }
}

pub(super) fn local_authority(edition: i64, at: &str, writable: bool) -> NativeRow {
    replace(
        &database_context(edition),
        &[
            ("observed_at", Val::Text(at.into())),
            ("updateability", Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into())),
        ],
    )
}

pub(super) fn suspect_local_authority(edition: i64, at: &str) -> NativeRow {
    replace(
        &database_context(edition),
        &[
            ("database_guid", Val::Text(DATABASE_GUID.into())),
            ("recovery_fork_guid", Val::Text(FORK_GUID.into())),
            ("database_file_guid", Val::Text(FILE_GUID.into())),
            ("observed_at", Val::Text(at.into())),
        ],
    )
}

pub(super) fn performance_row() -> NativeRow {
    NativeRow::of(&[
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

pub(super) fn database_counter_frames() -> Vec<NativeRow> {
    ["Log Bytes Flushed/sec", "Log Flushes/sec", "Log Flush Wait Time"]
        .into_iter()
        .map(|name| {
            let base = replace(
                &performance_row(),
                &[
                    ("counter_observed_at", Val::Text("2020-01-01T06:00:00.5000000Z".into())),
                    ("native_object", Val::Text("SQLServer:Databases".into())),
                    ("native_name", Val::Text(name.into())),
                    ("native_instance", Val::Text("shop".into())),
                ],
            );
            extend(
                &base,
                &[
                    ("selected_database_id", Val::Int(7)),
                    ("selected_database", Val::Text("shop".into())),
                    ("updateability", Val::Text("READ_WRITE".into())),
                    ("catalog_visible", Val::Int(1)),
                    ("catalog_matches", Val::Int(1)),
                    ("database_created", Val::Text("2019-01-01T04:00:00.3066667".into())),
                    ("database_guid", Val::Text("native-database-guid".into())),
                    ("recovery_fork_guid", Val::Text("native-recovery-fork".into())),
                    ("database_file_guid", Val::Text("native-file-guid".into())),
                ],
            )
        })
        .collect()
}

pub(super) fn suspect_page_row(active: i64, retained: i64) -> NativeRow {
    NativeRow::of(&[
        ("native_error", Val::Int(0)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.5000000Z".into())),
        ("native_database_id", Val::Int(7)),
        ("database_name", Val::Text("shop".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("count", Val::Int(active)),
        ("retained_rows", Val::Int(retained)),
        ("last_native_at", if active == 0 { Val::Null } else { Val::Text("2019-12-30T15:00:00.123".into()) }),
    ])
}

pub(super) fn oom_row() -> NativeRow {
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

pub(super) fn numa_layout(kind: MssqlNumaNodeKind) -> Vec<NativeRow> {
    kind.fields().iter().map(|field| NativeRow::of(&[("name", Val::Text(field.name.into()))])).collect()
}

pub(super) fn numa_row(kind: MssqlNumaNodeKind) -> NativeRow {
    NativeRow::of(
        &kind
            .fields()
            .iter()
            .map(|field| {
                (
                    field.name,
                    match field.kind {
                        MssqlNativeFieldKind::TextProperty => Val::Text("ONLINE DAC".into()),
                        MssqlNativeFieldKind::BooleanProperty => Val::Bool(false),
                        MssqlNativeFieldKind::Identity => Val::Int(0),
                        MssqlNativeFieldKind::IntegerProperty if field.name.ends_with("mask") => Val::Int(i64::MIN),
                        _ => Val::Int(17),
                    },
                )
            })
            .collect::<Vec<_>>(),
    )
}

pub(super) fn processor_row() -> NativeRow {
    NativeRow::of(&[
        ("host_processors", Val::Int(64)),
        ("online_schedulers", Val::Int(8)),
        ("numa_nodes", Val::Int(2)),
        ("edition", Val::Int(3)),
        ("major", Val::Text("16".into())),
        ("server_name", Val::Text("fixture-machine\\NATIVE".into())),
        ("machine_name", Val::Text("fixture-machine".into())),
        ("process_id", Val::Int(42)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("started_at_ticks", Val::Int(100)),
        ("ms_ticks", Val::Int(500)),
        ("process_user_time_ms", Val::Int(9_007_199_254_740_993)),
        ("process_kernel_time_ms", Val::Int(0)),
    ])
}

pub(super) fn cpu_pool_row() -> NativeRow {
    extend(
        &processor_row(),
        &[(
            "pool_cpu_rows",
            Val::Text(
                r#"[{"pool_id":1,"statistics_started_without_offset":"2020-01-01T05:00:00.003","total_cpu_usage_ms":"9007199254740993"},{"pool_id":2,"statistics_started_without_offset":"2020-01-01T05:00:00.003","total_cpu_usage_ms":"0"}]"#
                    .into(),
            ),
        )],
    )
}

pub(super) fn cpu_history_row() -> NativeRow {
    let record = r#"<Record id="7"><SchedulerMonitorEvent><SystemHealth><ProcessUtilization>10</ProcessUtilization><SystemIdle>50</SystemIdle><Unrelated>private-payload</Unrelated></SystemHealth></SchedulerMonitorEvent></Record>"#;
    extend(
        &processor_row(),
        &[
            ("record_ms_ticks", Val::Int(400)),
            ("host_platform", Val::Text("Windows".into())),
            ("record_bytes", Val::Int(record.encode_utf16().count() as i64 * 2)),
            ("cpu_record", Val::Text(record.into())),
        ],
    )
}

pub(super) fn wait_row(wait_type: &str, ms: i64) -> NativeRow {
    NativeRow::of(&[
        ("wait_type", Val::Text(wait_type.into())),
        ("waiting_tasks_count", Val::Int(3)),
        ("wait_time_ms", Val::Int(ms)),
        ("signal_wait_time_ms", Val::Int(1)),
        ("max_wait_time_ms", Val::Int(10)),
    ])
}

pub(super) fn pool_current_member(at: &str) -> NativeRow {
    let base = replace(
        &pool_member(),
        &[
            ("incarnation", Val::Text("11111111-1111-1111-1111-111111111111".into())),
            ("physical_incarnation", Val::Text("22222222-2222-2222-2222-222222222222".into())),
            ("observed_at", Val::Text(at.into())),
        ],
    );
    extend(
        &base,
        &[
            ("selected_database_id", Val::Int(7)),
            ("database_id", Val::Int(7)),
            ("pool_engine_edition", Val::Int(5)),
            ("native_tier", Val::Text("General Purpose".into())),
            ("server_performance_state", Val::Int(1)),
            ("metadata_visibility", Val::Int(1)),
        ],
    )
}

pub(super) fn space_row() -> NativeRow {
    NativeRow::of(&[
        ("row_kind", Val::Int(0)),
        ("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into())),
        ("database_name", Val::Text("sample".into())),
        ("native_id", Val::Int(1)),
        ("name", Val::Text("PRIMARY".into())),
        ("total", Val::Int(1000)),
        ("used", Val::Int(100)),
        ("max_bytes", Val::Null),
        ("can_grow", Val::Int(1)),
        ("reuse_wait", Val::Text("NOTHING".into())),
        ("users", Val::Int(50)),
        ("internals", Val::Null),
        ("versions", Val::Int(50)),
    ])
}

pub(super) fn file_row() -> NativeRow {
    NativeRow::of(&[
        ("row_kind", Val::Int(1)),
        ("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into())),
        ("database_name", Val::Text("sample".into())),
        ("database_id", Val::Int(5)),
        ("native_id", Val::Int(1)),
        ("file_guid", Val::Null),
        ("file_type", Val::Int(0)),
        ("file_type_desc", Val::Text("ROWS".into())),
        ("file_state", Val::Int(0)),
        ("file_state_desc", Val::Text("ONLINE".into())),
        ("data_space_id", Val::Int(1)),
        ("name", Val::Text("sample-data".into())),
        ("size_pages", Val::Int(128)),
        ("max_size_pages", Val::Int(-1)),
        ("growth", Val::Int(64)),
        ("is_percent_growth", Val::Bool(false)),
        ("is_read_only", Val::Bool(false)),
        ("filegroup_read_only", Val::Bool(false)),
        ("is_sparse", Val::Bool(false)),
        ("database_is_snapshot", Val::Bool(false)),
        ("used_pages", Val::Int(64)),
    ])
}

pub(super) fn storage_io_row() -> NativeRow {
    NativeRow::of(&[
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

pub(super) fn database_properties_row(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text(at.into())),
        ("metadata_visibility", Val::Int(1)),
        ("property_error_number", Val::Int(0)),
        ("selected_database_id", Val::Int(5)),
        ("selected_database", Val::Text("sample".into())),
        ("catalog_database_id", Val::Int(5)),
        ("native_engine_edition", Val::Int(3)),
        ("catalog_created_without_offset", Val::Text("2019-12-01T08:30:00.003".into())),
        ("local_role_state", Val::Int(1)),
        ("local_role_interface", Val::Null),
        ("local_role_observed_at", Val::Text(at.into())),
        ("local_role_error_number", Val::Null),
        ("local_role_catalog_id", Val::Int(5)),
        ("local_role_catalog_state", Val::Int(0)),
        ("local_role_metadata_visibility", Val::Int(1)),
        ("local_role_rows", Val::Null),
        ("local_role_replica_id", Val::Null),
        ("local_role_group_database_id", Val::Null),
        ("local_role_observer_replica_id", Val::Null),
        ("local_role_is_primary", Val::Null),
        ("database_name", Val::Text("sample".into())),
        ("state", Val::Int(0)),
        ("state_desc", Val::Text("ONLINE".into())),
        ("user_access", Val::Int(0)),
        ("user_access_desc", Val::Text("MULTI_USER".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("is_read_only", Val::Bool(false)),
        ("is_in_standby", Val::Bool(false)),
        ("is_broker_enabled", Val::Bool(false)),
        ("collation_name", Val::Text("Latin1_General_100_CI_AS".into())),
        ("compatibility_level", Val::Int(160)),
        ("snapshot_isolation_state", Val::Int(1)),
        ("snapshot_isolation_state_desc", Val::Text("ON".into())),
        ("is_read_committed_snapshot_on", Val::Bool(true)),
        ("is_auto_shrink_on", Val::Bool(false)),
        ("is_auto_create_stats_on", Val::Bool(true)),
        ("is_auto_update_stats_on", Val::Bool(true)),
        ("is_auto_update_stats_async_on", Val::Bool(false)),
        ("is_parameterization_forced", Val::Bool(false)),
        ("is_query_store_on", Val::Bool(true)),
        ("page_verify_option", Val::Int(2)),
        ("page_verify_option_desc", Val::Text("CHECKSUM".into())),
        ("recovery_model", Val::Int(1)),
        ("recovery_model_desc", Val::Text("FULL".into())),
        ("delayed_durability", Val::Int(0)),
        ("delayed_durability_desc", Val::Text("DISABLED".into())),
        ("containment", Val::Int(0)),
        ("containment_desc", Val::Text("NONE".into())),
        ("is_encrypted", Val::Bool(false)),
        ("is_ledger_on", Val::Bool(false)),
        ("is_change_feed_enabled", Val::Bool(false)),
        ("is_published", Val::Bool(false)),
        ("is_subscribed", Val::Bool(false)),
        ("is_merge_published", Val::Bool(false)),
        ("is_distributor", Val::Bool(false)),
        ("is_accelerated_database_recovery_on", Val::Bool(false)),
        ("target_recovery_time_in_seconds", Val::Int(0)),
        ("last_good_checkdb_without_offset", Val::Text("2019-12-28T23:10:00.003".into())),
    ])
}

pub(super) fn scoped_setting_row() -> NativeRow {
    NativeRow::of(&[
        ("name", Val::Text("MAXDOP".into())),
        ("value_text", Val::Text("9007199254740993".into())),
        ("secondary_value_text", Val::Null),
        ("is_value_default", Val::Bool(true)),
    ])
}

pub(super) fn server_setting_row() -> NativeRow {
    NativeRow::of(&[
        ("name", Val::Text("max degree of parallelism".into())),
        ("value", Val::Text("8".into())),
        ("value_in_use", Val::Text("0".into())),
    ])
}

pub(super) fn query_store_options_row() -> NativeRow {
    NativeRow::of(&[
        ("engine_edition", Val::Int(3)),
        ("tempdb", Val::Int(1)),
        ("log_bytes", Val::Int(1)),
        ("replicas", Val::Int(0)),
        ("waits", Val::Int(1)),
        ("metadata_visibility", Val::Int(1)),
        ("variants", Val::Int(1)),
        ("page_server_read_availability", Val::Int(0)),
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
        ("wait_stats_capture_mode", Val::Int(1)),
        ("wait_stats_capture_mode_desc", Val::Text("ON".into())),
        ("capture_policy_execution_count", Val::Int(30)),
        ("capture_policy_total_compile_cpu_time_ms", Val::Int(1000)),
        ("capture_policy_total_execution_cpu_time_ms", Val::Int(100)),
        ("capture_policy_stale_threshold_hours", Val::Int(24)),
    ])
}

pub(super) fn pvs_layout(edition: i64, major: i64, view: i64, column: i64) -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(edition)),
        ("major", Val::Int(major)),
        ("native_view", Val::Int(view)),
        ("adr_column", Val::Int(column)),
    ])
}

pub(super) fn pvs_row() -> NativeRow {
    NativeRow::of(&[
        ("pvs_filegroup_id", Val::Int(1)),
        ("persistent_version_store_size_kb", Val::Int(9_007_199_254_740_993)),
        ("online_index_version_store_size_kb", Val::Null),
        ("current_aborted_transaction_count", Val::Int(0)),
        ("oldest_active_transaction_id", Val::Int(9_007_199_254_740_993)),
        ("min_transaction_timestamp", Val::Int(-1)),
        ("offrow_version_cleaner_start_time", Val::Text("2020-01-01T07:58:30.1533333".into())),
        ("offrow_version_cleaner_end_time", Val::Null),
    ])
}

pub(super) fn memory_clerks_row() -> NativeRow {
    NativeRow::of(&[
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

pub(super) fn scheduler_columns() -> Vec<NativeRow> {
    MSSQL_SCHEDULER_FIELDS.iter().map(|field| NativeRow::of(&[("name", Val::Text(field.name.into()))])).collect()
}

pub(super) fn schedulers_row() -> NativeRow {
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

pub(super) fn instance_performance_row(at: &str) -> NativeRow {
    let mut values = performance_row()
        .columns()
        .map(|(key, value)| (key.to_owned(), value.clone()))
        .collect::<std::collections::BTreeMap<_, _>>();
    for row in [instance_metadata(), instance_epoch(100)] {
        values.extend(row.columns().map(|(key, value)| (key.to_owned(), value.clone())));
    }
    for column in ["observed_at", "counter_observed_at"] {
        values.insert(column.into(), Val::Text(at.into()));
    }
    for column in ["rg_group_id", "rg_pool_id", "rg_name", "rg_statistics_started_without_offset"] {
        values.insert(column.into(), Val::Null);
    }
    NativeRow::of(&values.iter().map(|(key, value)| (key.as_str(), value.clone())).collect::<Vec<_>>())
}

pub(super) fn temp_log_layout_row() -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(3)),
        ("major", Val::Int(16)),
        ("database_id", Val::Int(2)),
        ("metadata_visible", Val::Int(1)),
        ("log_permission", Val::Int(1)),
        ("usage_columns", Val::Int(3)),
        ("file_columns", Val::Int(4)),
        ("reuse_columns", Val::Int(1)),
    ])
}

pub(super) fn temp_log_row() -> NativeRow {
    let base = replace(
        &space_row(),
        &[
            ("database_name", Val::Null),
            ("name", Val::Text("tempdb".into())),
            ("total", Val::Int(9_007_199_254_740_993)),
            ("used", Val::Int(0)),
            ("reuse_wait", Val::Text("ACTIVE_TRANSACTION".into())),
        ],
    );
    extend(&base, &[("database_id", Val::Int(2))])
}

pub(super) fn tempdb_metadata_layout_row() -> NativeRow {
    NativeRow::of(&[
        ("metadata_enabled", Val::Int(1)),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("database_id", Val::Int(2)),
        ("database_created", Val::Text("2020-01-01T08:00:00.003".into())),
        ("permission", Val::Int(1)),
        ("metadata_visible", Val::Int(1)),
        ("columns_present", Val::Int(6)),
    ])
}

pub(super) fn tempdb_metadata_row() -> NativeRow {
    NativeRow::of(&[
        ("metadata_enabled", Val::Int(1)),
        ("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into())),
        ("database_id", Val::Int(2)),
        ("database_created", Val::Text("2020-01-01T08:00:00.003".into())),
        ("memory_consumer_id", Val::Int(42)),
        ("memory_consumer_type", Val::Int(2)),
        ("memory_consumer_type_desc", Val::Text("VARHEAP".into())),
        ("memory_consumer_desc", Val::Text("Transaction".into())),
        ("allocated_bytes", Val::Int(8192)),
        ("used_bytes", Val::Int(4096)),
    ])
}

pub(super) fn compiler_gateway_row() -> NativeRow {
    NativeRow::of(&[
        ("pool_id", Val::Int(2)),
        ("name", Val::Text("Big Gateway".into())),
        ("max_count", Val::Int(1)),
        ("active_count", Val::Int(1)),
        ("waiter_count", Val::Int(2)),
        ("threshold_factor", Val::Int(8)),
        ("threshold", Val::Int(9_007_199_254_740_993)),
        ("is_active", Val::Bool(true)),
    ])
}

pub(super) fn missing_index_row() -> NativeRow {
    NativeRow::of(&[
        ("group_handle", Val::Int(7)),
        ("database_id", Val::Int(5)),
        ("object_id", Val::Int(100)),
        ("index_handle", Val::Int(8)),
        ("created_without_offset", Val::Text("2026-11-10T07:00:00.123".into())),
        ("last_seek", Val::Text("2026-11-10T07:01:00.123".into())),
        ("last_scan", Val::Null),
        ("schema_name", Val::Text("dbo".into())),
        ("table_name", Val::Text("Child".into())),
        ("equality_columns", Val::Text("[tenant]]id], [owner, name]".into())),
        ("inequality_columns", Val::Null),
        ("included_columns", Val::Text("[payload]".into())),
        ("user_seeks", Val::Int(2)),
        ("user_scans", Val::Int(0)),
        ("avg_total_user_cost", Val::Float(1.25)),
        ("avg_user_impact", Val::Float(85.0)),
        ("last_used", Val::Text("2026-11-10T07:00:00Z".into())),
    ])
}

pub(super) fn cache_summary_row() -> NativeRow {
    NativeRow::of(&[
        ("visible_plans", Val::Int(5)),
        ("total_plans", Val::Int(3)),
        ("known_sizes", Val::Int(3)),
        ("total_bytes", Val::Int(9_007_199_254_740_993)),
        ("adhoc_lookup_one_entries", Val::Int(1)),
        ("prepared_lookup_one_entries", Val::Int(2)),
        ("adhoc_lookup_one_bytes", Val::Int(1024)),
        ("prepared_lookup_one_bytes", Val::Int(9_007_199_254_739_969)),
    ])
}

pub(super) fn tuning_layout_row() -> NativeRow {
    NativeRow::of(&[
        ("metadata_visibility", Val::Bool(true)),
        ("automatic_tuning", Val::Int(1)),
        ("recommendations", Val::Int(1)),
        ("query_store", Val::Int(1)),
        ("forcing_type", Val::Int(1)),
        ("runtime_replica", Val::Int(1)),
        ("hints", Val::Int(1)),
        ("hint_replica", Val::Int(1)),
        ("hint_source", Val::Int(1)),
    ])
}

pub(super) fn tuning_option_row() -> NativeRow {
    NativeRow::of(&[
        ("name", Val::Text("FORCE_LAST_GOOD_PLAN".into())),
        ("desired_state_desc", Val::Text("ON".into())),
        ("actual_state_desc", Val::Text("OFF".into())),
        ("reason_desc", Val::Text("DISABLED".into())),
    ])
}

pub(super) fn tuning_forced_row() -> NativeRow {
    NativeRow::of(&[
        ("query_id", Val::Int(3)),
        ("plan_id", Val::Int(9)),
        ("force_failure_count", Val::Int(9_007_199_254_740_993)),
        ("last_force_failure_reason_desc", Val::Text("NO_PLAN".into())),
        ("last_execution", Val::Text("2020-01-01T00:00:00Z".into())),
        ("forcing", Val::Text("MANUAL".into())),
    ])
}

pub(super) fn queue_row() -> NativeRow {
    NativeRow::of(&[
        ("confirmed_count", Val::Int(0)),
        ("unattributed_count", Val::Int(0)),
        ("longest_wait_ms", Val::Null),
        ("unattributed_longest_wait_ms", Val::Null),
    ])
}

pub(super) fn version_store_row() -> NativeRow {
    NativeRow::of(&[("native_rows", Val::Int(1)), ("known_rows", Val::Int(1)), ("reserved_space_kb", Val::Int(0))])
}

pub(super) fn sequence_row() -> NativeRow {
    NativeRow::of(&[
        ("native_id", Val::Text("identity:123:1".into())),
        ("name", Val::Text("dbo.items.id".into())),
        ("table_name", Val::Text("dbo.items".into())),
        ("current_value", Val::Text("9007199254740993".into())),
        ("step", Val::Text("1".into())),
        ("min_value", Val::Text("1".into())),
        ("max_value", Val::Text("9223372036854775807".into())),
        ("cycles", Val::Int(0)),
    ])
}
