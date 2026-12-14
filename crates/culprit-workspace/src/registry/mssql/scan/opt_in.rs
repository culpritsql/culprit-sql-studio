use super::harness::{binding, compose, denied, extend, route_probe, scan_options};
use crate::ProviderReads;
use culprit_core::{SnapshotDraft as Snapshot, SnapshotOptIn};
use culprit_model::{coverage::SourceState, error_detail::CollectionStop, snapshot_options::SnapshotOptions};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::{
    self, ScriptError, activity_memory_columns, activity_metadata, database_context, instance_epoch, instance_metadata,
    instance_pressure, memory_clerks_row, pool_member, replace, schedulers_columns, schedulers_row,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::SourceShutdown;
use std::sync::Arc;

async fn acquire_pair(handler: scripted::ScanHandler, opt_in: SnapshotOptIn) -> (Snapshot, Snapshot) {
    let default_driver = binding("fixture.invalid", handler.clone());
    let default = compose(default_driver.acquire("fixture", &scan_options()).await.unwrap());
    assert_eq!(default_driver.source_shutdown(), SourceShutdown::Quiescent);

    let mut enabled = scan_options();
    match opt_in {
        SnapshotOptIn::TaskSpace => enabled.collect_task_space = true,
        SnapshotOptIn::SharedResources => enabled.collect_shared_resources = true,
        SnapshotOptIn::MemoryFailures => enabled.collect_memory_failures = true,
        SnapshotOptIn::RequestMemory => enabled.collect_request_memory = true,
        SnapshotOptIn::NativeFailures => enabled.collect_native_failures = true,
        SnapshotOptIn::PageWaitTargets => enabled.collect_page_wait_targets = true,
        SnapshotOptIn::SessionMemory => unreachable!(),
    }
    let opted_driver = binding("fixture.invalid", handler);
    let opted_in = compose(opted_driver.acquire("fixture", &enabled).await.unwrap());
    assert_eq!(opted_driver.source_shutdown(), SourceShutdown::Quiescent);
    (default, opted_in)
}

fn assert_opt_in_contract(opt_in: SnapshotOptIn, default: &Snapshot, opted_in: &Snapshot) {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let spec = culprit_core::native_spec(owner);
    assert!(!spec.snapshot_opt_in_has_evidence(opt_in, default), "{opt_in:?} leaked into default scan");
    assert!(spec.snapshot_opt_in_has_evidence(opt_in, opted_in), "{opt_in:?} produced no composed evidence");

    let mut changed = opted_in
        .sources
        .iter()
        .filter(|outcome| {
            let previous = default.sources.iter().find(|item| item.source == outcome.source);
            previous.is_none_or(|item| item.state != outcome.state)
        })
        .map(|outcome| outcome.source.as_str())
        .collect::<Vec<_>>();
    let mut declared = spec.snapshot_opt_in_sources(opt_in).to_vec();
    changed.sort_unstable();
    declared.sort_unstable();
    assert_eq!(changed, declared, "{opt_in:?} changed sources must match native_spec");
    for source in &declared {
        if let Some(outcome) = default.sources.iter().find(|item| item.source == *source) {
            assert_eq!(outcome.state, SourceState::NotApplicable, "{opt_in:?} default state for {source}");
        }
    }
}

fn details_row(id: i64, sql: &str) -> NativeRow {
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

fn participant_row(ordinal: usize, row: &NativeRow) -> NativeRow {
    let get = |name: &str| row.columns().find(|(key, _)| *key == name).map(|(_, value)| value.clone()).unwrap();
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
        values.push((output, get(input)));
    }
    NativeRow::of(&values)
}

fn agent_layout_rows() -> Vec<NativeRow> {
    let groups: &[&[(&str, i64)]] = &[
        &[
            ("job_id", 36),
            ("name", 231),
            ("enabled", 48),
            ("start_step_id", 56),
            ("version_number", 56),
            ("date_created", 61),
            ("date_modified", 61),
        ],
        &[("job_id", 36), ("step_id", 56), ("step_name", 231), ("subsystem", 231), ("database_name", 231)],
        &[
            ("instance_id", 56),
            ("job_id", 36),
            ("step_id", 56),
            ("step_name", 231),
            ("run_status", 56),
            ("run_date", 56),
            ("run_time", 56),
            ("run_duration", 56),
            ("sql_message_id", 56),
            ("sql_severity", 56),
            ("retries_attempted", 56),
            ("server", 231),
        ],
        &[
            ("session_id", 56),
            ("job_id", 36),
            ("run_requested_date", 61),
            ("run_requested_source", 231),
            ("queued_date", 61),
            ("start_execution_date", 61),
            ("stop_execution_date", 61),
            ("last_executed_step_id", 56),
            ("last_executed_step_date", 61),
            ("next_scheduled_run_date", 61),
        ],
        &[("session_id", 56), ("agent_start_date", 61)],
        &[("servicename", 231), ("status", 56), ("last_startup_time", 43)],
    ];
    groups
        .iter()
        .enumerate()
        .flat_map(|(kind, fields)| {
            fields.iter().map(move |(column, native_type)| {
                NativeRow::of(&[
                    ("kind", Val::Int(kind as i64)),
                    ("column_name", Val::Text((*column).into())),
                    ("object_id", Val::Int(100 + kind as i64)),
                    ("is_sysadmin", Val::Int(1)),
                    ("msdb_access", Val::Int(1)),
                    ("object_select", Val::Int(1)),
                    ("service_visibility", Val::Int(1)),
                    ("native_type", Val::Int(*native_type)),
                    ("native_length", Val::Int(256)),
                    ("native_nullable", Val::Int(1)),
                ])
            })
        })
        .collect()
}

fn agent_handler(empty_inventory: bool) -> scripted::ScanHandler {
    const AT: &str = "2020-01-01T06:00:00Z";
    const JOB: &str = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb";
    let layout = agent_layout_rows();
    let context = NativeRow::of(&[
        ("observed_at", Val::Text(AT.into())),
        ("session_id", Val::Int(7)),
        ("agent_started_without_offset", Val::Text("2020-01-01T07:59:00.000".into())),
        ("servicename", Val::Text("SQL Server Agent (MSSQLSERVER)".into())),
        ("service_status", Val::Int(4)),
        ("started_with_offset", Val::Text("2020-01-01T07:59:00.000+02:00".into())),
    ]);
    let mut job_fields = vec![
        ("observed_at", Val::Text(AT.into())),
        ("job_id", Val::Text(JOB.into())),
        ("name", Val::Text("current job".into())),
        ("enabled", Val::Int(1)),
        ("start_step_id", Val::Int(1)),
        ("version_number", Val::Int(2)),
    ];
    for field in [
        "created_without_offset",
        "modified_without_offset",
        "activity_session_id",
        "requested_without_offset",
        "request_source",
        "queued_without_offset",
        "started_without_offset",
        "stopped_without_offset",
        "last_executed_step_id",
        "last_step_without_offset",
        "next_scheduled_run_date",
    ] {
        job_fields.push((field, Val::Null));
    }
    let job = NativeRow::of(&job_fields);
    let step = NativeRow::of(&[
        ("observed_at", Val::Text(AT.into())),
        ("job_id", Val::Text(JOB.into())),
        ("step_id", Val::Int(1)),
        ("step_name", Val::Text("current step".into())),
        ("subsystem", Val::Text("TSQL".into())),
        ("database_name", Val::Text(String::new())),
    ]);
    let history = NativeRow::of(&[
        ("observed_at", Val::Text(AT.into())),
        ("job_id", Val::Text(JOB.into())),
        ("instance_id", Val::Int(2_147_483_647)),
        ("step_id", Val::Int(1)),
        ("step_name", Val::Text("stored step".into())),
        ("run_status", Val::Int(0)),
        ("run_date", Val::Int(20_200_101)),
        ("run_time", Val::Int(0)),
        ("run_duration", Val::Int(250_101)),
        ("sql_message_id", Val::Int(0)),
        ("sql_severity", Val::Int(0)),
        ("retries_attempted", Val::Int(0)),
        ("server", Val::Text(String::new())),
    ]);
    Arc::new(move |sql, _params, _limit| {
        if let Some(reply) = route_probe(sql, 3, "shop") {
            return reply;
        }
        if sql.contains("SERVERPROPERTY('ServerName')") && sql.contains("SERVERPROPERTY('ProcessID')") {
            return (Ok(vec![instance_metadata()]), None);
        }
        if sql.contains("FROM sys.dm_os_sys_info") && sql.contains("sqlserver_start_time_ms_ticks") {
            return (Ok(vec![instance_epoch(100)]), None);
        }
        if sql.contains("FROM sys.dm_os_sys_memory") && sql.contains("system_low_memory_signal_state") {
            return (Ok(vec![instance_pressure()]), None);
        }
        if sql.contains("IS_SRVROLEMEMBER(N'sysadmin')") && sql.contains("msdb.dbo.sysjobs") {
            return (Ok(layout.clone()), None);
        }
        if sql.contains("FROM msdb.dbo.syssessions") && sql.contains("agent_started_without_offset") {
            return (Ok(vec![context.clone()]), None);
        }
        if sql.contains("FROM msdb.dbo.sysjobs") && sql.contains("start_step_id") {
            return (Ok(if empty_inventory { vec![] } else { vec![job.clone()] }), None);
        }
        if sql.contains("FROM msdb.dbo.sysjobsteps") && sql.contains("subsystem") {
            return (Ok(if empty_inventory { vec![] } else { vec![step.clone()] }), None);
        }
        if sql.contains("FROM msdb.dbo.sysjobhistory") && sql.contains("run_duration") {
            return (Ok(if empty_inventory { vec![] } else { vec![history.clone()] }), None);
        }
        if sql.contains("FROM sys.server_event_sessions") || sql.contains("FROM sys.dm_xe_sessions") {
            return (Err(ScriptError::Stopped(CollectionStop::TimedOut)), None);
        }
        (denied(), None)
    })
}

#[tokio::test]
async fn opt_in_spec_matches_task_space_coverage() {
    let context = extend(&database_context(5), &[("task_space_permission", Val::Int(1))]);
    let task = extend(
        &activity_metadata(42),
        &[
            ("task_session_id", Val::Int(42)),
            ("task_request_id", Val::Int(0)),
            ("task_execution_context_id", Val::Int(0)),
            ("task_database_id", Val::Int(2)),
            ("user_allocated_pages", Val::Int(i64::MAX)),
            ("user_deallocated_pages", Val::Int(0)),
            ("internal_allocated_pages", Val::Null),
            ("internal_deallocated_pages", Val::Int(9_007_199_254_740_993)),
        ],
    );
    let check = participant_row(0, &task);
    let details = details_row(42, "SELECT value FROM dbo.orders WHERE id=42");
    let platform = replace(&instance_metadata(), &[("edition", Val::Int(5))]);
    let handler: scripted::ScanHandler = Arc::new(move |sql, _params, _limit| {
        if let Some(reply) = route_probe(sql, 5, "shop") {
            return reply;
        }
        if sql.contains("SERVERPROPERTY('ServerName')") && sql.contains("SERVERPROPERTY('ProcessID')") {
            return (Ok(vec![platform.clone()]), None);
        }
        if sql.contains("FROM sys.databases sd") && sql.contains("AS task_space_permission") {
            return (Ok(vec![context.clone()]), None);
        }
        if sql.contains("FROM sys.dm_db_task_space_usage su") && sql.contains("user_objects_alloc_page_count") {
            return (Ok(vec![task.clone()]), None);
        }
        if sql.contains("r.session_id AS checked_session_id") && sql.contains("FROM sys.dm_exec_requests") {
            return (Ok(vec![check.clone()]), None);
        }
        if sql.contains("FROM @ids.nodes('/activity/row')") && sql.contains("OUTER APPLY sys.dm_exec_sql_text(") {
            return (Ok(vec![details.clone()]), None);
        }
        (denied(), None)
    });
    let (default, opted_in) = acquire_pair(handler, SnapshotOptIn::TaskSpace).await;
    assert_opt_in_contract(SnapshotOptIn::TaskSpace, &default, &opted_in);
}

#[tokio::test]
async fn opt_in_spec_matches_shared_resources_coverage() {
    let handler: scripted::ScanHandler = Arc::new(|sql, _params, _limit| {
        if let Some(reply) = route_probe(sql, 3, "shop") {
            return reply;
        }
        if sql.contains("FROM sys.dm_os_memory_clerks") && sql.contains("pages_kb") {
            return (Ok(vec![memory_clerks_row()]), None);
        }
        if sql.contains("FROM sys.all_columns") && sql.contains("OBJECT_ID(N'sys.dm_os_schedulers')") {
            return (Ok(schedulers_columns()), None);
        }
        if sql.contains("FROM sys.dm_os_sys_memory") && sql.contains("system_low_memory_signal_state") {
            return (Ok(vec![instance_pressure()]), None);
        }
        if sql.contains("FROM sys.dm_os_schedulers") && sql.contains("ORDER BY [scheduler_id]") {
            return (Ok(vec![schedulers_row()]), None);
        }
        (denied(), None)
    });
    let (default, opted_in) = acquire_pair(handler, SnapshotOptIn::SharedResources).await;
    assert_opt_in_contract(SnapshotOptIn::SharedResources, &default, &opted_in);
}

#[tokio::test]
async fn opt_in_spec_matches_memory_failures_coverage() {
    let oom = NativeRow::of(&[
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
    ]);
    let handler: scripted::ScanHandler = Arc::new(move |sql, _params, _limit| {
        if let Some(reply) = route_probe(sql, 5, "shop") {
            return reply;
        }
        if sql.contains("FROM sys.dm_user_db_resource_governance g") && sql.contains("elastic_pool_name") {
            return (Ok(vec![pool_member()]), None);
        }
        if sql.trim() == "SELECT /* culprit */ CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition" {
            return (Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])]), None);
        }
        if sql.contains("FROM sys.dm_os_out_of_memory_events") && sql.contains("oom_cause") {
            return (Ok(vec![oom.clone(), oom.clone()]), None);
        }
        (denied(), None)
    });
    let (default, opted_in) = acquire_pair(handler, SnapshotOptIn::MemoryFailures).await;
    assert_opt_in_contract(SnapshotOptIn::MemoryFailures, &default, &opted_in);
}

#[tokio::test]
async fn opt_in_spec_matches_request_memory_coverage() {
    let context = database_context(5);
    let grant_row = extend(
        &activity_metadata(42),
        &[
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
        ],
    );
    let details = details_row(42, "SELECT * FROM dbo.orders WHERE id=42");
    let platform = replace(&instance_metadata(), &[("edition", Val::Int(5))]);
    let handler: scripted::ScanHandler = Arc::new(move |sql, _params, _limit| {
        if let Some(reply) = route_probe(sql, 5, "shop") {
            return reply;
        }
        if sql.contains("SERVERPROPERTY('ServerName')") && sql.contains("SERVERPROPERTY('ProcessID')") {
            return (Ok(vec![platform.clone()]), None);
        }
        if sql.contains("FROM sys.databases sd") && sql.contains("database_created_without_offset") {
            return (Ok(vec![context.clone()]), None);
        }
        if sql.contains("COL_LENGTH(N'sys.dm_exec_query_memory_grants',c.name)") {
            return (Ok(activity_memory_columns()), None);
        }
        if sql.contains("FROM sys.dm_exec_query_memory_grants mg") && sql.contains("grant_requested_without_offset") {
            return (Ok(vec![grant_row.clone()]), None);
        }
        if sql.contains("FROM @ids.nodes('/activity/row')") && sql.contains("OUTER APPLY sys.dm_exec_sql_text(") {
            return (Ok(vec![details.clone()]), None);
        }
        (denied(), None)
    });
    let (default, opted_in) = acquire_pair(handler, SnapshotOptIn::RequestMemory).await;
    assert_opt_in_contract(SnapshotOptIn::RequestMemory, &default, &opted_in);
}

#[tokio::test]
async fn opt_in_spec_matches_native_failures_and_agent_inventory_binding() {
    let (default, opted_in) = acquire_pair(agent_handler(false), SnapshotOptIn::NativeFailures).await;
    assert_opt_in_contract(SnapshotOptIn::NativeFailures, &default, &opted_in);
    let (jobs, complete) = culprit_core::facts::mssql::agent_jobs(&opted_in).unwrap();
    assert!(complete && jobs.is_valid_read(true));

    let empty_driver = binding("fixture.invalid", agent_handler(true));
    let mut enabled = SnapshotOptions { collect_native_failures: true, ..scan_options() };
    enabled.plans = 0;
    let empty_snapshot = compose(empty_driver.acquire("fixture", &enabled).await.unwrap());
    assert_eq!(empty_driver.source_shutdown(), SourceShutdown::Quiescent);
    let (empty_jobs, complete) = culprit_core::facts::mssql::agent_jobs(&empty_snapshot).unwrap();
    assert!(complete && empty_jobs.is_valid_read(true));
}

#[tokio::test]
async fn opt_in_spec_matches_page_wait_targets_coverage() {
    let lookup_context =
        extend(&database_context(5), &[("page_info_available", Val::Int(1)), ("page_permission", Val::Int(1))]);
    let observation = extend(&database_context(5), &[("task_visibility", Val::Bool(true))]);
    let platform = replace(&instance_metadata(), &[("edition", Val::Int(5))]);
    let handler: scripted::ScanHandler = Arc::new(move |sql, _params, _limit| {
        if let Some(reply) = route_probe(sql, 5, "shop") {
            return reply;
        }
        if sql.contains("SERVERPROPERTY('ServerName')") && sql.contains("SERVERPROPERTY('ProcessID')") {
            return (Ok(vec![platform.clone()]), None);
        }
        if sql.contains("FROM sys.databases sd")
            && sql.contains("AS page_info_available")
            && sql.contains("AS page_permission")
        {
            return (Ok(vec![lookup_context.clone()]), None);
        }
        if sql.contains("FROM sys.dm_exec_requests r")
            && sql.contains("PAGELATCH[_]%")
            && sql.contains("@task_visibility AS task_visibility")
        {
            return (Ok(vec![observation.clone()]), None);
        }
        (denied(), None)
    });
    let (default, opted_in) = acquire_pair(handler, SnapshotOptIn::PageWaitTargets).await;
    assert_opt_in_contract(SnapshotOptIn::PageWaitTargets, &default, &opted_in);
}
