//! Scripted native scan and opt-in coverage runners exposed to Workspace inspection tests.
use crate::{
    activity::{
        ActivityReader, IdentityDetail, ReadOptions, database_context::fixture::row as db_context,
        fixture_metadata::metadata,
    },
    read::{NativeRead, ReadError, ReadResult},
    resources::test_support::{FakeRead, instance_pressure_row, replace},
    value::{Rec, Val},
};
use culprit_model::{
    Coverage, DatabaseIdentity, Error, ErrorCode, NativeQueryIdentity, WorkloadKind, catalog::Setting,
    snapshot_options::SnapshotOptions, workload::RuntimePopulationCatalog,
};
use culprit_mssql_knowledge::{
    agent_jobs::capture::AgentInventory,
    operations::storage::OperationalScan,
    plan_capture::MssqlPlan,
    probe::{Probe, QueryStoreProbe},
    query_store::compilation::capture::CompilationRead,
    request_work::progress::MssqlProgress,
    resources::scan_pressure::PressureReadings,
    scan::PopulationWorkloads,
    scan_workload::Workload,
};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionTarget, SourceShutdown};

pub fn demo_workload() -> Workload {
    crate::workload::demo_workload()
}

pub async fn opt_in_task_space_coverage() -> Coverage {
    let base_context = authority_row(&metadata(42));
    let mut context_cols = base_context.columns().map(|(k, v)| (k, v.clone())).collect::<Vec<_>>();
    context_cols.push(("task_space_permission", Val::Int(1)));
    let context = replace(&Rec::of(&context_cols), &[("session_id", Val::Null)]);
    let base_task = metadata(42);
    let mut task_cols = base_task.columns().map(|(k, v)| (k, v.clone())).collect::<Vec<_>>();
    task_cols.extend([
        ("task_session_id", Val::Int(42)),
        ("task_request_id", Val::Int(0)),
        ("task_execution_context_id", Val::Int(0)),
        ("task_database_id", Val::Int(2)),
        ("user_allocated_pages", Val::Int(i64::MAX)),
        ("user_deallocated_pages", Val::Int(0)),
        ("internal_allocated_pages", Val::Null),
        ("internal_deallocated_pages", Val::Int(9_007_199_254_740_993)),
    ]);
    let task = Rec::of(&task_cols);
    let check = participant_row(0, &task);
    let mut reader = ActivityReader::new(
        FakeRead::new(vec![
            Ok(vec![context.clone()]),
            Ok(vec![task]),
            Ok(vec![check.clone()]),
            Ok(vec![details_row(42, "SELECT value FROM dbo.orders WHERE id=42")]),
            Ok(vec![check]),
            Ok(vec![context]),
        ]),
        ReadOptions {
            budget: crate::task_space::bounded_budget(&CollectionBudget::default()),
            identity: IdentityDetail::AzureDatabase,
        },
        "fixture.invalid".into(),
        1433,
    );
    let (snapshot, coverage) = crate::task_space::collect_from(&mut reader).await;
    assert!(snapshot.is_some());
    coverage
}

pub async fn opt_in_shared_resources_coverage() -> Coverage {
    let mut reader = FakeRead::new(vec![
        Ok(vec![crate::test_support::archive_rows::memory_clerks_row()]),
        Ok(crate::schedulers::fixture_columns()),
        Ok(vec![crate::test_support::archive_rows::schedulers_row()]),
    ]);
    let read = crate::resource_counters::collect_from(&mut reader, true, true, false, None).await;
    assert!(read.counters.is_some());
    read.coverage
}

pub async fn opt_in_memory_failures_coverage() -> Coverage {
    let oom = Rec::of(&[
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
    let mut reader = FakeRead::new(vec![
        Ok(vec![crate::resources::pool::test_support::identity_row()]),
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![oom.clone(), oom]),
        Ok(vec![crate::resources::pool::test_support::identity_row()]),
    ]);
    let (snapshot, coverage) = crate::memory_failures::collect_from(&mut reader, true, 5).await;
    assert!(snapshot.is_some());
    coverage
}

pub async fn opt_in_request_memory_coverage() -> Coverage {
    let context = db_context(5);
    let mut values = metadata(42).columns().map(|(k, v)| (k.to_owned(), v.clone())).collect::<Vec<_>>();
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
    let grant_row = Rec::of(&values.iter().map(|(k, v)| (k.as_str(), v.clone())).collect::<Vec<_>>());
    let mut reader = ActivityReader::new(
        FakeRead::new(vec![
            Ok(vec![crate::grants::fixture::platform()]),
            Ok(vec![context.clone()]),
            Ok(crate::activity::memory::fields::columns()),
            Ok(vec![grant_row]),
            Ok(vec![details_row(42, "SELECT * FROM dbo.orders WHERE id=42")]),
            Ok(vec![context]),
        ]),
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    );
    let (rows, coverage) = crate::request_memory::collect_from(&mut reader).await;
    assert!(rows.is_some());
    coverage
}

pub async fn opt_in_native_failures_coverage() -> (AgentInventory, Coverage) {
    let mut agent = FakeRead::new(agent_replies());
    let budget = crate::jobs::bounded_budget(&CollectionBudget::upper_limits());
    let (capture, mut coverage) = crate::jobs::collect_from(&mut agent, &budget, "fixture.invalid", 1433).await;
    let inventory = capture.unwrap();
    let mut buffer = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::TimedOut))]);
    let (buffer_capture, buffer_coverage) =
        crate::native_failures::collect_from(&mut buffer, "fixture.invalid", 1433).await;
    assert!(buffer_capture.is_none());
    coverage.merge(buffer_coverage);
    (inventory, coverage)
}

pub async fn opt_in_empty_agent_inventory() -> AgentInventory {
    let mut inputs = agent_replies();
    for index in [6, 7, 8] {
        inputs[index] = Ok(vec![]);
    }
    let mut io = FakeRead::new(inputs);
    let budget = crate::jobs::bounded_budget(&CollectionBudget::upper_limits());
    crate::jobs::capture(&mut io, crate::jobs::ReadSubject::Connected, &budget, "fixture.invalid", 1433).await.unwrap()
}

pub async fn opt_in_page_wait_targets_coverage() -> Coverage {
    let context = db_context(5);
    let mut reader = ActivityReader::new(
        FakeRead::new(vec![Ok(vec![context.clone()]), Ok(vec![context.clone()]), Ok(vec![context])]),
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    );
    let (snapshot, coverage) = crate::page_waits::collect_from(&mut reader, false).await;
    assert!(snapshot.is_some());
    coverage
}

pub struct AzurePopulationFixture {
    pub workloads: PopulationWorkloads,
    pub identity: DatabaseIdentity,
    pub compilation: CompilationRead,
    pub query_identity: NativeQueryIdentity,
    pub options: SnapshotOptions,
}

pub async fn azure_population_fixture() -> AzurePopulationFixture {
    let options = SnapshotOptions { window_minutes: 60, top_queries: 1, plans: 0, ..Default::default() };
    let window = azure_window_row();
    let final_window = replace(&window, &[("window_clock", Val::Text("2020-01-01T07:01:00.0000002Z".into()))]);
    let layout = replace(
        &qs_layout_row(),
        &[("replicas", Val::Int(1)), ("waits", Val::Int(0)), ("engine_edition", Val::Int(5))],
    );
    let groups = vec![replica_row(1, 1, None), replica_row(7, 2, Some("read-member"))];
    let summary = qs_summary_row();
    let definition = qs_definition_row("SELECT 1");
    let lengths = Rec::of(
        &definition
            .columns()
            .filter(|(key, _)| matches!(*key, "id" | "source_bytes"))
            .map(|(key, value)| (key, value.clone()))
            .collect::<Vec<_>>(),
    );
    let runtime = |group: i64, duration: f64| {
        replace(
            &summary,
            &[("replica_group_id", Val::Int(group)), ("duration_us", Val::Float(duration)), ("is_forced", Val::Null)],
        )
    };
    let db_compile = Rec::of(&[
        ("compiles", Val::Float(5.0)),
        ("compile_ms", Val::Float(6000.0)),
        ("first_compile", Val::Text("2020-01-01T06:00:00Z".into())),
        ("last_compile", Val::Text("2020-01-01T06:01:00Z".into())),
    ]);
    let script = vec![
        Ok(vec![layout.clone()]),
        Ok(groups.clone()),
        Ok(vec![window]),
        Ok(vec![runtime(1, 4_000.0), runtime(7, 40_000.0)]),
        Ok(vec![]),
        Ok(vec![lengths]),
        Ok(vec![definition]),
        Ok(vec![Rec::of(&[("minutes", Val::Int(60))])]),
        Ok(vec![]),
        Ok(vec![crate::test_support::archive_rows::compilation_row()]),
        Ok(vec![db_compile]),
        Ok(vec![final_window]),
        Ok(vec![layout]),
        Ok(groups),
    ];
    let mut reader = crate::query_store::Reader::new(FakeRead::new(script));
    let mut workloads = crate::collect::populations::acquire(&mut reader, &options).await;
    let shutdown = reader.close().await;
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    let context = reader.compilation_context("saved-alias.invalid", 1433);
    workloads.finish_compilation(60, shutdown, context);
    let identity = workloads.database_identity("culprit_demo", "saved-alias.invalid", 1433).unwrap();
    let mut pressure = culprit_model::resources::Pressure::default();
    let mut coverage = Coverage::default();
    let compilation = workloads.take_compilation().attach(&mut pressure, &mut coverage).unwrap();
    let query_identity = crate::query_store::decode::query_identity(&summary).unwrap();
    assert_eq!(reader.queries(), 14);
    AzurePopulationFixture { workloads: workloads.into_readings(), identity, compilation, query_identity, options }
}

pub fn failed_population_workloads(with_plan_cache: bool) -> (RuntimePopulationCatalog, PopulationWorkloads) {
    let catalog = crate::query_store::replicas::decode_catalog(&[replica_row(1, 1, None), replica_row(7, 2, None)])
        .unwrap()
        .population_catalog()
        .unwrap();
    let mut requested =
        crate::collect::populations::failed_part(&CollectionStop::ByteLimit.error(), Some(catalog.clone()));
    if with_plan_cache {
        let mut cache = demo_workload();
        cache.kind = Some(WorkloadKind::PlanCache);
        cache.source = "Plan cache".into();
        cache.windowed = false;
        cache.window_start = None;
        cache.window_end = None;
        cache.population = None;
        cache.population_catalog = None;
        requested.workload = Some(cache);
    }
    let populations = catalog
        .populations
        .iter()
        .map(|population| {
            (
                population.identity.clone(),
                crate::collect::populations::failed_part(&CollectionStop::ByteLimit.error(), Some(catalog.clone())),
            )
        })
        .collect();
    let workloads = crate::collect::populations::Workloads::fixture(requested, populations, Some(catalog.clone()));
    (catalog, workloads.into_readings())
}

pub fn retained_actual_plan_fixture() -> MssqlPlan {
    let xml = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM @Rows" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="100" EstimatedTotalSubtreeCost="1"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10000" ActualExecutions="1" /></RunTimeInformation><TableScan><Object Table="[@Rows]" /></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let context = crate::cached_statements::context(&crate::grants::fixture::row()).unwrap();
    let row = crate::actual::retained::RetainedPlan {
        context,
        query: None,
        native_plan: None,
        statement: crate::query_store::payload::Payload::Unavailable(
            culprit_model::plan::PayloadUnavailable::NotCollected,
        ),
        statement_utf16_bytes: None,
        module_parameters: None,
        current_type_schema: None,
        source_utf16_bytes: Some(xml.encode_utf16().count() * 2),
        payload: crate::query_store::payload::Payload::Text(xml.into()),
        executions: "9007199254740993".into(),
        last_start_without_offset: Some("2020-01-01T10:01:00.0070000".into()),
    };
    let read_context = culprit_protocol::NativeReadContext {
        target: DatabaseIdentity::server(culprit_mssql_knowledge::ID, "app", "controlled-fixture.invalid", 1433, None)
            .into(),
        partition: culprit_protocol::SourcePartition::InstanceLocal {
            member: Some(culprit_model::SharedResourceIdentity {
                engine: culprit_mssql_knowledge::ID,
                kind: culprit_model::SharedResourceKind::Instance,
                namespace: culprit_model::NativeIdentity::new("controlled-test"),
                native: culprit_model::NativeIdentity::new("instance"),
            }),
            epoch: Some("controlled-native-epoch".into()),
        },
        observed_from: "2026-11-14T12:00:00Z".into(),
        observed_until: "2026-11-14T12:00:01Z".into(),
        database_writable: None,
    };
    crate::actual::plan_from_retained(
        crate::actual::retained::Read { setting_on: Some(false), plan: Some(row) },
        &read_context,
    )
    .unwrap()
}

pub fn sample_progress_fixture() -> MssqlProgress {
    let xml = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM orders" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="100" EstimatedTotalSubtreeCost="1"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10" ActualExecutions="1" /></RunTimeInformation><TableScan><Object Table="[orders]"/></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let plan = culprit_mssql_knowledge::plan_capture::parse_native_statement(xml, Some("0x0123456789ABCDEF")).unwrap();
    MssqlProgress {
        session: "42".into(),
        taken_at: "2020-01-01T12:00:00Z".into(),
        running: Some(true),
        state: Some("running".into()),
        wait: None,
        wait_ms: Some(0.0),
        elapsed_ms: Some(500.0),
        cpu_ms: Some(20.0),
        logical_reads: Some(100.0),
        page_server_reads: Some("9007199254740993".into()),
        command_completion: None,
        statement: Some("SELECT id FROM orders".into()),
        plan: Some(plan),
        nodes: vec![],
        note: None,
    }
}

pub async fn operational_scan_fixture(
    database: &str,
    active_suspect: i64,
    retained_suspect: i64,
    unconfirmed: bool,
    denied_files: bool,
) -> OperationalScan {
    let mut responses = vec![
        Ok(vec![replace(
            &crate::operations::native::test_support::space_row(),
            &[("database_name", Val::Text(database.into()))],
        )]),
        if denied_files {
            Err(ReadError::Source(Error::new(ErrorCode::PermissionDenied, "denied")))
        } else {
            Ok(vec![
                replace(
                    &crate::operations::native::test_support::space_row(),
                    &[("database_name", Val::Text(database.into()))],
                ),
                replace(
                    &crate::operations::native::test_support::file_row(),
                    &[("database_name", Val::Text(database.into()))],
                ),
            ])
        },
        Ok(vec![crate::operations::native::test_support::temp_space_row()]),
        Ok(vec![]),
        Ok(vec![Rec::of(&[
            ("native_error", Val::Int(0)),
            ("observed_at", Val::Text("2020-01-01T06:00:00.5000000Z".into())),
            ("native_database_id", Val::Int(7)),
            ("database_name", Val::Text(database.into())),
            ("updateability", Val::Text("READ_WRITE".into())),
            ("count", Val::Int(active_suspect)),
            ("retained_rows", Val::Int(retained_suspect)),
            (
                "last_native_at",
                if active_suspect == 0 { Val::Null } else { Val::Text("2019-12-30T15:00:00.123".into()) },
            ),
        ])]),
    ];
    let _ = &mut responses;
    let mut io = FakeRead::new(responses);
    if unconfirmed {
        io.shutdown = SourceShutdown::Unconfirmed;
    }
    let identity = DatabaseIdentity::server(culprit_mssql_knowledge::ID, database, "fixture.invalid", 1433, None);
    let target = CollectionTarget::from(identity.clone());
    let probe = Probe {
        version: "16.0.4135.4".into(),
        major: 16,
        edition: "Standard Edition (64-bit)".into(),
        engine_edition: 3,
        database: database.into(),
        data_bytes: None,
        can_view_database_state: Some(true),
        can_view_server_state: Some(false),
        can_showplan: Some(true),
        can_view_definition: Some(true),
        login: "admin".into(),
        user: "dbo".into(),
        started_at: None,
        query_store: QueryStoreProbe::Failed(crate::read::invalid_data()),
        deployment: culprit_mssql_knowledge::platform::Deployment::from_observation(3, None, false, None),
    };
    let server = crate::probe::server_info(&probe, vec![], vec![], crate::conn::standalone_owner());
    crate::operations::collect_with(&mut io, &probe, target, &server, Some(&identity)).await
}

pub async fn replication_scan_fixture(
    edition: i64,
    unconfirmed: bool,
) -> (Option<PressureReadings>, Vec<Setting>, Coverage) {
    const ID: &str = "11111111-2222-3333-4444-555555555555";
    let layout = Rec::of(&[
        ("hadr_enabled", if edition == 8 { Val::Null } else { Val::Int(1) }),
        ("lag_column", Val::Int(1)),
        ("primary_column", Val::Int(1)),
        ("distributed_column", Val::Int(1)),
        ("basic_column", Val::Int(1)),
        ("dtc_column", Val::Int(1)),
        ("database_failover_column", Val::Int(1)),
        ("cluster_column", Val::Int(1)),
        ("required_secondaries_column", Val::Int(1)),
        ("sequence_column", Val::Int(1)),
        ("seeding_column", Val::Int(1)),
        ("read_write_routing_column", Val::Int(1)),
    ]);
    let availability = Rec::of(&[
        ("group_id", Val::Text(ID.into())),
        ("group_database_id", Val::Text(ID.into())),
        ("replica_id", Val::Text(ID.into())),
        ("database_id", Val::Int(5)),
        ("database_name", Val::Text("shop".into())),
        ("native_name", Val::Text("secondary".into())),
        ("is_local", Val::Int(0)),
        ("is_primary", Val::Int(0)),
        ("state", Val::Int(0)),
        ("native_state", Val::Text("NOT SYNCHRONIZING".into())),
        ("mode", Val::Int(0)),
        ("native_mode", Val::Text("ASYNCHRONOUS_COMMIT".into())),
        ("is_suspended", Val::Int(1)),
        ("suspend_reason", Val::Int(2)),
        ("synchronization_health", Val::Int(0)),
        ("log_send_queue_kb", Val::Int(9_007_199_254_740_993)),
        ("redo_queue_kb", Val::Int(42)),
        ("log_send_rate_kb_per_second", Val::Null),
        ("redo_rate_kb_per_second", Val::Int(0)),
        ("secondary_lag_seconds", Val::Int(31)),
        ("is_commit_participant", Val::Int(0)),
        ("database_state", Val::Int(0)),
        ("native_database_state", Val::Text("ONLINE".into())),
        ("native_synchronization_health", Val::Text("NOT_HEALTHY".into())),
        ("native_suspend_reason", Val::Text("SUSPEND_FROM_REDO".into())),
        ("filestream_send_rate_kb_per_second", Val::Int(0)),
        ("low_water_mark_for_ghosts", Val::Null),
        ("recovery_lsn", Val::Text("9999999999999999999999999".into())),
        ("truncation_lsn", Val::Null),
        ("last_sent_lsn", Val::Text("9007199254740993".into())),
        ("last_received_lsn", Val::Null),
        ("last_hardened_lsn", Val::Text("0".into())),
        ("last_redone_lsn", Val::Text("42".into())),
        ("end_of_log_lsn", Val::Null),
        ("last_commit_lsn", Val::Text("41".into())),
        ("last_sent_without_offset", Val::Text("2020-01-01T01:00:00.003".into())),
        ("last_received_without_offset", Val::Null),
        ("last_hardened_without_offset", Val::Null),
        ("last_redone_without_offset", Val::Text("2020-01-01T01:00:01.007".into())),
        ("last_commit_without_offset", Val::Text("2020-01-01T01:00:00.000".into())),
        ("group_catalog_id", Val::Text(ID.into())),
        ("group_state_id", Val::Text(ID.into())),
        ("group_name", Val::Text("shop-group".into())),
        ("group_primary_replica", Val::Text("primary".into())),
        ("group_primary_recovery_health", Val::Int(1)),
        ("group_native_primary_recovery_health", Val::Text("ONLINE".into())),
        ("group_secondary_recovery_health", Val::Null),
        ("group_native_secondary_recovery_health", Val::Null),
        ("group_synchronization_health", Val::Int(1)),
        ("group_native_synchronization_health", Val::Text("PARTIALLY_HEALTHY".into())),
        ("group_failure_condition_level", Val::Int(3)),
        ("group_health_check_timeout_ms", Val::Int(30_000)),
        ("group_automated_backup_preference", Val::Int(2)),
        ("group_native_automated_backup_preference", Val::Text("SECONDARY".into())),
        ("group_is_distributed", Val::Int(0)),
        ("group_is_basic", Val::Int(0)),
        ("group_dtc_support", Val::Int(0)),
        ("group_database_failover", Val::Int(0)),
        ("group_cluster_type", Val::Int(0)),
        ("group_native_cluster_type", Val::Text("WSFC".into())),
        ("group_required_secondaries", Val::Int(0)),
        ("group_configuration_sequence", Val::Int(9_007_199_254_740_993)),
        ("replica_catalog_id", Val::Text(ID.into())),
        ("replica_state_id", Val::Text(ID.into())),
        ("replica_role", Val::Int(2)),
        ("replica_native_role", Val::Text("SECONDARY".into())),
        ("replica_operational_state", Val::Null),
        ("replica_native_operational_state", Val::Null),
        ("replica_connected_state", Val::Int(0)),
        ("replica_native_connected_state", Val::Text("DISCONNECTED".into())),
        ("replica_recovery_health", Val::Null),
        ("replica_native_recovery_health", Val::Null),
        ("replica_synchronization_health", Val::Int(0)),
        ("replica_native_synchronization_health", Val::Text("NOT_HEALTHY".into())),
        ("replica_last_connect_error_number", Val::Int(35206)),
        ("replica_last_connect_error_without_offset", Val::Text("2020-01-01T00:59:00.003".into())),
        ("replica_failover_mode", Val::Int(1)),
        ("replica_native_failover_mode", Val::Text("MANUAL".into())),
        ("replica_session_timeout_seconds", Val::Int(10)),
        ("replica_primary_role_allow_connections", Val::Int(2)),
        ("replica_native_primary_role_allow_connections", Val::Text("ALL".into())),
        ("replica_secondary_role_allow_connections", Val::Int(1)),
        ("replica_native_secondary_role_allow_connections", Val::Text("READ_ONLY".into())),
        ("replica_seeding_mode", Val::Int(1)),
        ("replica_native_seeding_mode", Val::Text("MANUAL".into())),
        ("replica_endpoint_url", Val::Text("TCP://native-replica.invalid:5022".into())),
        ("replica_read_only_routing_url", Val::Text("TCP://read-replica.invalid:1433".into())),
        ("replica_read_write_routing_url", Val::Null),
        ("replica_backup_priority", Val::Int(50)),
        ("replica_created_without_offset", Val::Text("2020-01-01T00:00:00.003".into())),
        ("replica_modified_without_offset", Val::Text("2020-01-01T00:30:00.003".into())),
    ]);
    let primary = replace(
        &availability,
        &[
            ("replica_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
            ("replica_catalog_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
            ("replica_state_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
            ("replica_role", Val::Int(1)),
            ("replica_native_role", Val::Text("PRIMARY".into())),
            ("native_name", Val::Text("primary".into())),
            ("is_local", Val::Int(1)),
            ("is_primary", Val::Int(1)),
        ],
    );
    let replies = if edition == 8 && unconfirmed {
        vec![
            Ok(vec![Rec::of(&[("availability_error", Val::Int(229))])]),
            Ok(vec![Rec::of(&[("availability_error", Val::Int(229))])]),
        ]
    } else if edition == 8 {
        vec![
            Ok(vec![layout]),
            Ok(vec![primary, availability]),
            Ok(vec![Rec::of(&[("availability_error", Val::Int(229))])]),
        ]
    } else {
        vec![Ok(vec![layout]), Ok(vec![primary, availability])]
    };
    let mut reader = FakeRead::new(replies);
    if unconfirmed {
        reader.shutdown = SourceShutdown::Unconfirmed;
    }
    let mut settings = Vec::new();
    let mut pressure = Some(PressureReadings::default());
    let coverage = crate::replication::collect_from(
        &mut reader,
        edition,
        "controlled permission guidance",
        &mut settings,
        &mut pressure,
    )
    .await;
    (pressure, settings, coverage)
}

fn authority_row(row: &Rec) -> Rec {
    let mut columns: Vec<_> = row.columns().map(|(name, value)| (name, value.clone())).collect();
    columns.extend([
        ("selected_database_id", Val::Int(7)),
        ("catalog_database_id", Val::Int(7)),
        ("catalog_database_name", Val::Text(crate::read::text(row, "database_name").unwrap())),
        ("database_created_without_offset", Val::Text("2019-01-01T00:00:00".into())),
        ("database_file_guid", Val::Text("11111111-2222-3333-4444-555555555555".into())),
        ("database_file_create_lsn", Val::Null),
        ("database_guid", Val::Null),
        ("recovery_fork_guid", Val::Null),
    ]);
    columns.extend(crate::activity::database_context::fixture::epoch_fields(true));
    Rec::of(&columns)
}

fn details_row(id: i64, sql: &str) -> Rec {
    Rec::of(&[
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

fn participant_row(ordinal: usize, row: &Rec) -> Rec {
    let get = |name: &str| row.columns().find(|(k, _)| *k == name).map(|(_, v)| v.clone()).unwrap();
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
    Rec::of(&values)
}

fn agent_replies() -> Vec<ReadResult<Vec<Rec>>> {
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
    let layout: Vec<Rec> = groups
        .iter()
        .enumerate()
        .flat_map(|(kind, fields)| {
            fields.iter().map(move |(column, native_type)| {
                Rec::of(&[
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
        .collect();
    const AT: &str = "2020-01-01T06:00:00Z";
    const JOB: &str = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb";
    let context = Rec::of(&[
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
    let job = Rec::of(&job_fields);
    let step = Rec::of(&[
        ("observed_at", Val::Text(AT.into())),
        ("job_id", Val::Text(JOB.into())),
        ("step_id", Val::Int(1)),
        ("step_name", Val::Text("current step".into())),
        ("subsystem", Val::Text("TSQL".into())),
        ("database_name", Val::Text(String::new())),
    ]);
    let history = Rec::of(&[
        ("observed_at", Val::Text(AT.into())),
        ("job_id", Val::Text(JOB.into())),
        ("instance_id", Val::Int(2147483647)),
        ("step_id", Val::Int(1)),
        ("step_name", Val::Text("stored step".into())),
        ("run_status", Val::Int(0)),
        ("run_date", Val::Int(20200101)),
        ("run_time", Val::Int(0)),
        ("run_duration", Val::Int(250101)),
        ("sql_message_id", Val::Int(0)),
        ("sql_severity", Val::Int(0)),
        ("retries_attempted", Val::Int(0)),
        ("server", Val::Text(String::new())),
    ]);
    vec![
        Ok(vec![crate::instance::test_support::metadata()]),
        Ok(vec![crate::instance::test_support::epoch(100)]),
        Ok(vec![instance_pressure_row()]),
        Ok(layout.clone()),
        Ok(vec![instance_pressure_row()]),
        Ok(vec![context.clone()]),
        Ok(vec![job]),
        Ok(vec![step]),
        Ok(vec![history]),
        Ok(layout),
        Ok(vec![context]),
        Ok(vec![crate::instance::test_support::metadata()]),
        Ok(vec![crate::instance::test_support::epoch(100)]),
    ]
}

fn replica_row(id: i64, role: i64, name: Option<&str>) -> Rec {
    Rec::of(&[
        ("replica_group_id", Val::Int(id)),
        ("role_type", Val::Int(role)),
        ("replica_name", name.map_or(Val::Null, |name| Val::Text(name.into()))),
    ])
}

fn qs_layout_row() -> Rec {
    Rec::of(&[
        ("engine_edition", Val::Int(3)),
        ("tempdb", Val::Int(0)),
        ("log_bytes", Val::Int(0)),
        ("waits", Val::Int(1)),
        ("variants", Val::Int(1)),
        ("page_server_read_availability", Val::Int(0)),
        ("replicas", Val::Int(0)),
        ("actual_state_desc", Val::Text("READ_WRITE".into())),
    ])
}

fn azure_window_row() -> Rec {
    Rec::of(&[
        ("database_name", Val::Text("culprit_demo".into())),
        ("engine_edition", Val::Int(5)),
        ("page_server_read_availability", Val::Int(0)),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("native_identity_rows", Val::Int(1)),
        ("incarnation", Val::Text("logical-database-guid".into())),
        ("physical_incarnation", Val::Text("physical-database-guid".into())),
        ("window_clock", Val::Text("2020-01-01T07:00:00Z".into())),
        ("intervals_retained", Val::Int(1)),
        (
            "native_intervals",
            Val::Text(
                "<intervals><interval id=\"1\" starts=\"2020-01-01T06:00:00Z\" ends=\"2020-01-01T07:00:00Z\"/></intervals>"
                    .into(),
            ),
        ),
        ("window_start", Val::Text("2020-01-01T06:00:00Z".into())),
        ("window_end", Val::Text("2020-01-01T07:00:00Z".into())),
        ("window_hours", Val::Float(1.0)),
        ("wait_stats_capture_mode_desc", Val::Null),
    ])
}

fn qs_summary_row() -> Rec {
    Rec::of(&[
        ("replica_group_id", Val::Null),
        ("query_id", Val::Int(3)),
        ("context_settings_id", Val::Int(5)),
        ("object_id", Val::Int(0)),
        ("query_hash", Val::Text("0123456789ABCDEF".into())),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("plan_id", Val::Int(4)),
        ("definition_plan_id", Val::Int(4)),
        ("plan_hash", Val::Text("0011223344556677".into())),
        ("plan_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("executions", Val::Int(2)),
        ("known_executions", Val::Int(2)),
        ("aborted", Val::Int(0)),
        ("aborted_us", Val::Float(0.0)),
        ("failed", Val::Int(1)),
        ("log_bytes", Val::Null),
        ("log_complete", Val::Int(1)),
        ("duration_us", Val::Float(4000.0)),
        ("cpu_us", Val::Float(3000.0)),
        ("logical_reads", Val::Float(10.0)),
        ("physical_reads", Val::Float(0.0)),
        ("row_total", Val::Float(2.0)),
        ("tempdb_pages", Val::Null),
        ("page_server_read_availability", Val::Int(0)),
        ("avg_page_server_io_reads", Val::Null),
        ("last_page_server_io_reads", Val::Null),
        ("min_page_server_io_reads", Val::Null),
        ("max_page_server_io_reads", Val::Null),
        ("stdev_page_server_io_reads", Val::Null),
        ("page_server_native_fragments", Val::Int(2)),
        ("page_server_native_row", Val::Null),
        ("page_server_native_interval", Val::Null),
        ("page_server_native_outcome", Val::Null),
        ("sum_sq_us", Val::Float(10_000_000.0)),
        ("min_us", Val::Int(1000)),
        ("max_us", Val::Int(3000)),
        ("first_seen", Val::Text("2020-01-01T06:00:00.1533333Z".into())),
        ("last_seen", Val::Text("2020-01-01T06:00:01.3066667Z".into())),
        ("is_forced", Val::Int(0)),
    ])
}

fn qs_definition_row(sql: &str) -> Rec {
    Rec::of(&[
        ("id", Val::Int(3)),
        ("family_variant_id", Val::Null),
        ("query_id", Val::Int(3)),
        ("context_settings_id", Val::Int(5)),
        ("object_id", Val::Int(0)),
        ("query_hash", Val::Text("0123456789ABCDEF".into())),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("source_bytes", Val::Int((sql.encode_utf16().count() * 2) as i64)),
        ("encrypted", Val::Bool(false)),
        ("restricted", Val::Bool(false)),
        ("payload", Val::Text(sql.into())),
    ])
}
