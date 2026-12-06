use super::harness::{binding, compose_populations, denied, extend, route_probe};
use culprit_core::{
    Coverage, DatabaseIdentity, PopulationAcquisition, Provider, Snapshot, SnapshotDraft as SavedSnapshot,
    SnapshotOptions, SourceState, WorkloadKind, engine_ids,
    telemetry::{CollectionStop, SourceShutdown},
};
use culprit_model::workload::RuntimePopulationCatalog;
use culprit_mssql::{
    query_store::{identity::query_identity, replicas::Catalog as ReplicaCatalog},
    row::{NativeRow, Val},
    scan::{MAX_POPULATION_SNAPSHOT_BYTES, PopulationWorkloads, WorkloadRead, serialized_size},
};
use culprit_mssql_provider::{
    native_test_support::scripted::{self, compilation_row, demo_workload, replace},
    sources,
};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

fn shared() -> Snapshot {
    let mut snapshot: Box<SavedSnapshot> =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.options = Some(SnapshotOptions::default());
    snapshot.workload = None;
    snapshot.notes.clear();
    // Native shared context remains useful in the requested report but must not multiply without a total limit.
    snapshot.tables[0].name = "private-shared-object-".repeat(1_024);
    snapshot.sources = vec![culprit_core::SourceOutcome {
        source: culprit_core::coverage::SourceId::parse(sources::TABLES.name).expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    }];
    snapshot.checked_pair().unwrap()
}

fn replica_row(id: i64, role: i64, name: Option<&str>) -> NativeRow {
    NativeRow::of(&[
        ("replica_group_id", Val::Int(id)),
        ("role_type", Val::Int(role)),
        ("replica_name", name.map_or(Val::Null, |name| Val::Text(name.into()))),
    ])
}

fn qs_options_row() -> NativeRow {
    NativeRow::of(&[
        ("engine_edition", Val::Int(5)),
        ("tempdb", Val::Int(0)),
        ("log_bytes", Val::Int(0)),
        ("waits", Val::Int(0)),
        ("variants", Val::Int(1)),
        ("page_server_read_availability", Val::Int(0)),
        ("replicas", Val::Int(1)),
        ("desired_state", Val::Int(2)),
        ("desired_state_desc", Val::Text("READ_WRITE".into())),
        ("actual_state", Val::Int(2)),
        ("actual_state_desc", Val::Text("READ_WRITE".into())),
        ("readonly_reason", Val::Int(0)),
        ("current_storage_size_mb", Val::Int(10)),
        ("flush_interval_seconds", Val::Int(900)),
        ("interval_length_minutes", Val::Int(60)),
        ("max_storage_size_mb", Val::Int(1000)),
        ("stale_query_threshold_days", Val::Int(30)),
        ("max_plans_per_query", Val::Int(200)),
        ("query_capture_mode", Val::Int(2)),
        ("query_capture_mode_desc", Val::Text("AUTO".into())),
        ("size_based_cleanup_mode", Val::Int(1)),
        ("size_based_cleanup_mode_desc", Val::Text("AUTO".into())),
        ("wait_stats_capture_mode", Val::Null),
        ("wait_stats_capture_mode_desc", Val::Null),
        ("capture_policy_execution_count", Val::Null),
        ("capture_policy_total_compile_cpu_time_ms", Val::Null),
        ("capture_policy_total_execution_cpu_time_ms", Val::Null),
        ("capture_policy_stale_threshold_hours", Val::Null),
        ("metadata_visibility", Val::Int(1)),
    ])
}

fn azure_window_row() -> NativeRow {
    NativeRow::of(&[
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

fn qs_summary_row() -> NativeRow {
    NativeRow::of(&[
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

fn qs_definition_row(sql: &str) -> NativeRow {
    NativeRow::of(&[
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

fn failed_population_workloads(with_plan_cache: bool) -> (RuntimePopulationCatalog, PopulationWorkloads) {
    let rows = [replica_row(1, 1, None), replica_row(7, 2, None)];
    let catalog = ReplicaCatalog::decode(rows.iter()).unwrap().population_catalog().unwrap();
    let failed_read = || {
        let mut coverage = Coverage::default();
        coverage.source_failed(&sources::QUERY_STORE, &CollectionStop::ByteLimit.error());
        WorkloadRead { workload: None, waits: Vec::new(), coverage }
    };
    let mut requested = failed_read();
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
    let populations =
        catalog.populations.iter().map(|population| (population.identity.clone(), failed_read())).collect();
    (catalog.clone(), PopulationWorkloads { requested, populations, catalog: Some(catalog) })
}

#[tokio::test]
async fn completed_query_store_identity_replaces_endpoint_only_snapshot_identity_for_every_exact_group() {
    let options = SnapshotOptions { window_minutes: 60, top_queries: 1, plans: 0, ..Default::default() };
    let window = azure_window_row();
    let final_window = replace(&window, &[("window_clock", Val::Text("2020-01-01T07:01:00.0000002Z".into()))]);
    let layout = extend(
        &NativeRow::of(&[
            ("engine_edition", Val::Int(5)),
            ("tempdb", Val::Int(0)),
            ("log_bytes", Val::Int(0)),
            ("waits", Val::Int(0)),
            ("variants", Val::Int(1)),
            ("page_server_read_availability", Val::Int(0)),
            ("replicas", Val::Int(1)),
            ("actual_state_desc", Val::Text("READ_WRITE".into())),
        ]),
        &[("configured_log_rate_capability", Val::Int(0))],
    );
    let groups = vec![replica_row(1, 1, None), replica_row(7, 2, Some("read-member"))];
    let summary = qs_summary_row();
    let definition = qs_definition_row("SELECT 1");
    let lengths = NativeRow::of(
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
    let db_compile = NativeRow::of(&[
        ("compiles", Val::Float(5.0)),
        ("compile_ms", Val::Float(6000.0)),
        ("first_compile", Val::Text("2020-01-01T06:00:00Z".into())),
        ("last_compile", Val::Text("2020-01-01T06:01:00Z".into())),
    ]);
    let qs_replies: Arc<Mutex<VecDeque<(&'static str, &'static [&'static str], Vec<NativeRow>)>>> =
        Arc::new(Mutex::new(VecDeque::from(vec![
            (
                "layout",
                &["OBJECT_ID(N'sys.query_store_runtime_stats')", "avg_tempdb_space_used"][..],
                vec![layout.clone()],
            ),
            (
                "replicas",
                &["FROM sys.query_store_replicas", "replica_group_id,role_type,replica_name"][..],
                groups.clone(),
            ),
            (
                "window",
                &["FROM sys.query_store_runtime_stats_interval", "FROM sys.database_query_store_options"][..],
                vec![window],
            ),
            (
                "runtime",
                &["FROM culprit_runtime rs", "SUM(rs.culprit_duration_us) AS duration_us"][..],
                vec![runtime(1, 4_000.0), runtime(7, 40_000.0)],
            ),
            (
                "missing_index_askers",
                &["FROM sys.dm_db_missing_index_group_stats_query", "JOIN sys.query_store_query qsq"][..],
                vec![],
            ),
            (
                "query_lengths",
                &["DATALENGTH(t.query_sql_text) AS source_bytes", "LEFT JOIN sys.query_store_query_text"][..],
                vec![lengths],
            ),
            ("query_definitions", &["AS payload", "LEFT JOIN sys.query_context_settings"][..], vec![definition]),
            (
                "series_interval",
                &["SELECT CAST(interval_length_minutes AS int) AS minutes FROM sys.database_query_store_options"][..],
                vec![NativeRow::of(&[("minutes", Val::Int(60))])],
            ),
            (
                "series_totals",
                &["FROM culprit_runtime rs", "AS bucket,", "SUM(rs.culprit_duration_us) / 1000.0 AS total_ms"][..],
                vec![],
            ),
            (
                "compilation",
                &["FROM sys.query_store_query q", "q.count_compiles", "@ids.nodes('/ids/id')"][..],
                vec![compilation_row()],
            ),
            (
                "db_compilation",
                &["SUM(CAST(q.count_compiles AS float)) AS compiles", "FROM sys.query_store_query q"][..],
                vec![db_compile],
            ),
            (
                "final_window",
                &["FROM sys.query_store_runtime_stats_interval", "FROM sys.database_query_store_options"][..],
                vec![final_window],
            ),
            (
                "layout_recheck",
                &["OBJECT_ID(N'sys.query_store_runtime_stats')", "avg_tempdb_space_used"][..],
                vec![layout],
            ),
            (
                "replicas_recheck",
                &["FROM sys.query_store_replicas", "replica_group_id,role_type,replica_name"][..],
                groups,
            ),
        ])));
    let remaining = qs_replies.clone();
    let probe_qs_options = qs_options_row();
    let handler: scripted::ScanHandler = Arc::new(move |sql, _params, _limit| {
        if let Some(reply) = route_probe(sql, 5, "culprit_demo") {
            return reply;
        }
        if sql.contains("@culprit_query_store_options") {
            return (Ok(vec![probe_qs_options.clone()]), None);
        }
        if sql.contains("sys.query_store_") || sql.contains("sys.database_query_store_options") {
            let (step, expected, rows) = qs_replies.lock().unwrap().pop_front().expect("unexpected Query Store query");
            for clause in expected {
                assert!(sql.contains(clause), "Query Store step {step} expected clause {clause:?}, got: {sql}");
            }
            return (Ok(rows), None);
        }
        (denied(), None)
    });

    let driver = binding("saved-alias.invalid", handler);
    let acquisition = driver.acquire_populations("culprit_demo", &options).await.unwrap();
    assert_eq!(driver.source_shutdown(), SourceShutdown::Quiescent);
    assert!(remaining.lock().unwrap().is_empty(), "all 14 scripted Query Store queries must run");

    let batch = compose_populations(acquisition, &options);
    let expected_identity = DatabaseIdentity::server(
        engine_ids::MSSQL,
        "culprit_demo",
        "saved-alias.invalid",
        1433,
        Some("logical-database-guid".into()),
    );
    let expected_query_identity = query_identity(&summary).unwrap();

    assert_eq!(batch.requested.identity.as_ref(), Some(&expected_identity));
    assert!(batch.requested.workload.is_none(), "the unselected overview does not fabricate pooled history");
    let expected_context =
        culprit_core::facts::mssql::query_compilation(&batch.requested).unwrap().context.clone().unwrap();
    assert_eq!(batch.populations.len(), 2);
    for snapshot in &batch.populations {
        assert_eq!(snapshot.identity.as_ref(), Some(&expected_identity));
        assert_eq!(snapshot.workload_measurement().unwrap().database, expected_identity);
        let query = &snapshot.workload.as_ref().unwrap().queries[0];
        assert_eq!(query.native_identity.as_ref(), Some(&expected_query_identity));
        assert_eq!(
            culprit_core::facts::mssql::query_compilation(snapshot).unwrap().context.as_ref(),
            Some(&expected_context)
        );
    }
}

#[test]
fn an_output_limit_preserves_every_selector_but_never_leaves_omitted_catalog_data_healthy_empty() {
    let (catalog, workloads) = failed_population_workloads(false);
    let saved = shared();
    let mut base = saved.base().fields().clone();
    base.runtime_populations = Some(catalog.clone());
    let shared_name = base.tables[0].name.clone();
    let shared = Snapshot::from_parts(
        culprit_model::SnapshotBase::assemble(base, Coverage::default()).unwrap(),
        saved.native().clone(),
    )
    .unwrap();
    let options = SnapshotOptions::default();
    let common = serialized_size(&shared, MAX_POPULATION_SNAPSHOT_BYTES).unwrap();
    let limit = common * 2;
    let batch = compose_populations(
        PopulationAcquisition::from_mssql_fixture_workloads(&shared, workloads, &options, limit).unwrap(),
        &options,
    );
    assert_eq!(batch.requested.tables[0].name, shared_name, "the requested native capture retains its shared facts");
    assert_eq!(batch.populations.len(), 2);
    assert!(serialized_size(&batch, limit).unwrap() <= limit);
    for (index, snapshot) in batch.populations.iter().enumerate() {
        assert_eq!(
            snapshot.options.as_ref().unwrap().workload_population.as_ref(),
            Some(&catalog.populations[index].identity)
        );
        assert_eq!(snapshot.runtime_populations.as_ref(), Some(&catalog));
        if snapshot.tables.is_empty() {
            assert!(snapshot.server.capabilities.is_empty());
            assert!(snapshot.sources.iter().all(|source| source.state == SourceState::Unavailable));
            assert!(snapshot.index_usage_scope().is_none());
            assert!(!serde_json::to_string(snapshot).unwrap().contains(&shared_name));
        }
    }
    assert!(
        batch.populations.iter().any(|snapshot| snapshot.tables.is_empty()),
        "the total limit must exercise real omission"
    );
}

#[test]
fn a_missing_native_workload_still_retains_catalog_and_independent_default_cache_semantics() {
    let (catalog, workloads) = failed_population_workloads(true);
    let shared = shared();
    let options = SnapshotOptions::default();
    let batch = compose_populations(
        PopulationAcquisition::from_mssql_fixture_workloads(
            &shared,
            workloads,
            &options,
            MAX_POPULATION_SNAPSHOT_BYTES,
        )
        .unwrap(),
        &options,
    );
    assert_eq!(batch.catalog.as_ref(), Some(&catalog));
    let cache = batch.requested.workload.as_ref().unwrap();
    assert_eq!(cache.kind, Some(WorkloadKind::PlanCache));
    assert!(cache.population.is_none() && cache.population_catalog.is_none());
    assert!(batch.populations.iter().all(|snapshot| snapshot.workload.is_none()));
    assert!(
        batch.populations.iter().all(|snapshot| snapshot.waits.is_empty()),
        "failed exact groups never inherit connected-member wait totals"
    );
}

#[test]
fn recorded_mssql_workload_round_trips_identically_through_snapshot_native() {
    let workload = demo_workload();
    let bytes =
        serialized_size(&(&workload, &std::collections::HashMap::<String, String>::new()), 64 * 1024 * 1024).unwrap();
    let saved: Box<SavedSnapshot> =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    let expected = saved.workload.unwrap();
    let mut native = culprit_core::SnapshotNative::empty(engine_ids::MSSQL);
    let portable = native.record_mssql_workload(Some(workload)).unwrap();
    let saved = shared();
    let mut base = saved.base().fields().clone();
    base.workload = portable;
    let mut bound_native = saved.native().clone();
    bound_native.workload = native.workload;
    let snapshot =
        Snapshot::from_parts(culprit_model::SnapshotBase::assemble(base, Coverage::default()).unwrap(), bound_native)
            .unwrap();
    let round_trip = snapshot.into_draft().unwrap().workload.unwrap();
    assert_eq!(serde_json::to_value(&round_trip).unwrap(), serde_json::to_value(&expected).unwrap());
    assert_eq!(
        bytes,
        serialized_size(&(&expected, &std::collections::HashMap::<String, String>::new()), 64 * 1024 * 1024).unwrap()
    );
}
