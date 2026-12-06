use super::{YugabyteBinding, YugabyteProvider};
use culprit_core::TelemetryProvider;
use culprit_core::engine_ids;
use culprit_core::telemetry::MssqlDataset;
use culprit_core::{ConnectionSpec, Environment, MeasurementScope};
use culprit_core::{ErrorCode, Provider, telemetry::*};
fn spec() -> ConnectionSpec {
    let mut spec = ConnectionSpec {
        engine: Some(engine_ids::YUGABYTE),
        host: "127.0.0.1".into(),
        port: Some(std::env::var("CULPRIT_YSQL_TEST_PORT").expect("use owned Yugabyte fixture").parse().unwrap()),
        database: Some("culprit_yugabyte".into()),
        user: Some("yugabyte".into()),
        environment: Environment::Local,
        ..Default::default()
    };
    spec.options.insert("sslmode".into(), "disable".into());
    spec
}
#[test]
fn construction_is_offline_and_does_not_advertise_unimplemented_native_sources() {
    let provider = binding(&ConnectionSpec {
        engine: Some(engine_ids::YUGABYTE),
        host: "fixture.invalid".into(),
        port: Some(9),
        ..Default::default()
    })
    .unwrap();
    let request = CollectionRequest {
        subject: culprit_core::telemetry::CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: Default::default(),
    };
    let source = provider.telemetry_source(&request).unwrap();
    assert_eq!(source.query_count(), 0);
    for dataset in
        [SnapshotDataset::Mssql(MssqlDataset::MissingIndexes), SnapshotDataset::Mssql(MssqlDataset::TaskSpace)]
    {
        let unsupported = CollectionRequest {
            subject: culprit_core::telemetry::CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(dataset),
            ..request.clone()
        };
        assert_eq!(provider.telemetry_source(&unsupported).err().unwrap().code, ErrorCode::Unsupported);
    }
}
#[tokio::test]
#[ignore = "requires the owned YugabyteDB fixture"]
async fn node_snapshots_preserve_native_scope_and_export_no_postgres_heap_counters() {
    let provider = binding(&spec()).unwrap();
    for dataset in [
        SnapshotDataset::Settings,
        SnapshotDataset::StatementCounters,
        SnapshotDataset::StatementDefinitions,
        SnapshotDataset::Tables,
        SnapshotDataset::Indexes,
        SnapshotDataset::Columns,
        SnapshotDataset::ForeignKeys,
        SnapshotDataset::CheckConstraints,
        SnapshotDataset::Objects,
        SnapshotDataset::Triggers,
        SnapshotDataset::Partitions,
        SnapshotDataset::Statistics,
        SnapshotDataset::RetainedPlans,
    ] {
        let request = CollectionRequest {
            subject: culprit_core::telemetry::CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(dataset),
            budget: CollectionBudget { page_rows: 2, ..Default::default() },
        };
        let mut source = provider.telemetry_source(&request).unwrap();
        let initial = source.describe().await.unwrap();
        let mut cursor = None;
        let mut rows = vec![];
        loop {
            let CollectionRead::Page { records, next_cursor } =
                source.read_page(dataset.stream(), cursor.as_deref()).await.unwrap()
            else {
                panic!()
            };
            assert!(records.len() <= 2);
            assert!(records.iter().all(TelemetryRecord::is_valid));
            rows.extend(records);
            cursor = next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert!(completed.observation.covers_request(), "{dataset:?}: {:?}", completed.observation);
        if matches!(
            dataset,
            SnapshotDataset::Settings
                | SnapshotDataset::StatementCounters
                | SnapshotDataset::StatementDefinitions
                | SnapshotDataset::Tables
                | SnapshotDataset::Indexes
                | SnapshotDataset::Columns
        ) {
            assert!(!rows.is_empty(), "{dataset:?}");
        }
        for row in rows {
            if let TelemetryRecord::Operational(culprit_core::Observation {
                body: culprit_core::ObservationBody::StatementCounters(sample),
                ..
            }) = row
            {
                assert_eq!(sample.scope, MeasurementScope::Node);
                assert!(sample.identity.qualifiers.contains_key("node"));
                assert_eq!(sample.reset, culprit_core::ResetMarker::Unknown);
                assert!(
                    sample.totals.iter().all(|metric| {
                        !matches!(metric.unit, RuntimeMetricUnit::Pages { .. })
                            || matches!(
                                metric.key,
                                RuntimeMetricKey::TemporaryBlocksRead | RuntimeMetricKey::TemporaryBlocksWritten
                            )
                    }),
                    "temporary local blocks do not introduce PostgreSQL heap or shared-buffer metrics"
                );
            }
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    }
}

async fn capture_source(
    provider: &YugabyteBinding,
    selection: CollectionSelection,
) -> (CollectionDescription, Vec<TelemetryRecord>, ReadWorkMetrics) {
    let request = CollectionRequest {
        subject: culprit_core::telemetry::CollectionSubject::Database,
        selection,
        budget: Default::default(),
    };
    let collection = request.collection();
    let mut source = provider.telemetry_source(&request).unwrap();
    let initial = source.describe().await.unwrap();
    let mut all = vec![];
    for stream in collection.source_streams() {
        let mut cursor = None;
        loop {
            let CollectionRead::Page { records, next_cursor } =
                source.read_page(*stream, cursor.as_deref()).await.unwrap()
            else {
                panic!()
            };
            assert!(records.iter().all(TelemetryRecord::is_valid), "{records:?}");
            all.extend(records);
            cursor = next_cursor;
            if cursor.is_none() {
                break;
            }
        }
    }
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    let metrics = source.read_metrics().unwrap();
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    (completed, all, metrics)
}
#[tokio::test]
#[ignore = "requires the owned YugabyteDB fixture"]
async fn operational_sources_keep_sampling_and_retained_history_distinct_and_healthy_activity_avoids_locks() {
    let provider = binding(&spec()).unwrap();
    let (completed, records, _) =
        capture_source(&provider, CollectionSelection::plain_snapshot(SnapshotDataset::Operational)).await;
    assert!(
        records
            .iter()
            .any(|record| matches!(record,TelemetryRecord::Operational(row) if row.source=="pg_stat_database")),
        "{:?}",
        completed.observation
    );
    assert!(
        records
            .iter()
            .any(|record| matches!(record,TelemetryRecord::Operational(row) if row.source=="yb_servers_metrics")),
        "{:?}",
        completed.observation
    );
    let (activity, rows, metrics) = capture_source(&provider, CollectionSelection::plain_activity()).await;
    assert!(activity.observation.covers_request());
    assert!(rows.iter().all(|row| matches!(row, TelemetryRecord::Activity(_))));
    assert_eq!(
        activity.observation.activity().unwrap().population,
        ActivityPopulation::NodeClientBackendsAndConnectionWorkers
    );
    let templates = serde_json::to_string(&metrics).unwrap();
    assert!(!templates.contains("yb_lock_status"));
    assert!(!templates.contains("a.query ELSE"));
}
#[tokio::test]
#[ignore = "requires the owned YugabyteDB fixture"]
async fn node_baseline_preserves_idle_and_waiting_context_without_docdb_lock_or_sql_reads() {
    use culprit_pgwire::rows::tagged;
    use culprit_pgwire_host::INTERACTIVE;
    let provider = binding(&spec()).unwrap();
    let owner = culprit_yugabyte_provider::native_test_connector(&spec(), provider.0.engine())
        .unwrap()
        .connect_unsettled_for_test(INTERACTIVE)
        .await
        .unwrap();
    owner.batch_execute(&tagged("SET application_name='culprit_telemetry_owner'; BEGIN READ WRITE; UPDATE public.orders SET total=total WHERE id=42")).await.unwrap();
    let waiter = culprit_yugabyte_provider::native_test_connector(&spec(), provider.0.engine())
        .unwrap()
        .connect_unsettled_for_test(INTERACTIVE)
        .await
        .unwrap();
    waiter.batch_execute(&tagged("SET application_name='culprit_telemetry_waiter'; BEGIN READ WRITE")).await.unwrap();
    let wait = tokio::spawn(async move {
        let result = waiter.batch_execute(&tagged("UPDATE public.orders SET total=total WHERE id=42")).await;
        let _ = waiter.batch_execute(&tagged("ROLLBACK")).await;
        result
    });
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let request = CollectionRequest {
        subject: culprit_core::telemetry::CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: Default::default(),
    };
    // Describe freezes metadata only. Always release fixture transactions before inspecting its result.
    let mut source = provider.telemetry_source(&request).unwrap();
    let result = source.describe().await;
    owner.batch_execute(&tagged("ROLLBACK")).await.unwrap();
    wait.await.unwrap().unwrap();
    let initial = result.unwrap();
    let mut records = vec![];
    for stream in request.collection().source_streams() {
        let mut cursor = None;
        loop {
            let CollectionRead::Page { records: rows, next_cursor } =
                source.read_page(*stream, cursor.as_deref()).await.unwrap()
            else {
                panic!()
            };
            records.extend(rows);
            cursor = next_cursor;
            if cursor.is_none() {
                break;
            }
        }
    }
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert!(
        completed.observation.covers_request(),
        "the base request frame is complete; uncertainty is declared per request"
    );
    assert!(records.iter().any(|record|matches!(record,TelemetryRecord::Activity(row) if row.idle && row.client.as_ref().and_then(|c|c.application.as_deref())==Some("culprit_telemetry_owner"))),"{records:?}");
    assert!(records.iter().all(|record| matches!(record, TelemetryRecord::Activity(_))), "{records:?}");
    assert!(
        records.iter().any(|record| matches!(record, TelemetryRecord::Activity(row)
        if !row.idle && row.blocking_status == ActivityBlockingStatus::Unknown
        && row.client.as_ref().and_then(|client| client.application.as_deref()) == Some("culprit_telemetry_waiter"))),
        "{records:?}"
    );
    let templates = serde_json::to_string(&source.read_metrics()).unwrap();
    assert!(!templates.contains("yb_lock_status") && !templates.contains("a.query ELSE"));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
#[ignore = "requires the owned YugabyteDB fixture"]
async fn retained_plan_payloads_use_the_common_inventory_and_restricted_logins_never_touch_the_unsafe_view() {
    let roster = culprit_portable_roster::builtin_roster();
    use culprit_pgwire_host::INTERACTIVE;
    let provider = binding(&spec()).unwrap();
    let client = culprit_yugabyte_provider::native_test_connector(&spec(), provider.0.engine())
        .unwrap()
        .connect_unsettled_for_test(INTERACTIVE)
        .await
        .unwrap();
    client
        .simple_query("SELECT sum(total),max(id),count(*) FROM public.orders WHERE id=42 /* retained_export_fixture */")
        .await
        .unwrap();
    let (description, records, _) =
        capture_source(&provider, CollectionSelection::plain_snapshot(SnapshotDataset::RetainedPlans)).await;
    assert!(description.observation.covers_request());
    assert!(!records.is_empty());
    for record in records {
        let record = ExportedRecord::new_in(
            &description,
            &CaptureIdentity { observation_id: "retained-plan-fixture".into(), revision: None },
            record,
            roster.require(&description.target.engine()).unwrap(),
        )
        .unwrap();
        assert!(!serde_json::to_string(&record).unwrap().contains("max_exec_time_params"));
    }
    let mut restricted = spec();
    restricted.user = Some("smoke_reader".into());
    restricted.password = std::env::var("CULPRIT_SMOKE_LIMITED_PASSWORD").ok().map(Into::into);
    let provider = binding(&restricted).unwrap();
    let request = CollectionRequest {
        subject: culprit_core::telemetry::CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::RetainedPlans),
        budget: Default::default(),
    };
    let mut source = provider.telemetry_source(&request).unwrap();
    source.describe().await.unwrap();
    let error = source.read_page(SnapshotDataset::RetainedPlans.stream(), None).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    let metrics = serde_json::to_string(&source.read_metrics()).unwrap();
    assert!(!metrics.contains("FROM pg_catalog.yb_pg_stat_plans"));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

fn binding(spec: &ConnectionSpec) -> culprit_core::Result<YugabyteBinding> {
    YugabyteProvider::new(spec).map(YugabyteBinding)
}
#[test]
fn archive_sources_match_provider_coverage() {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_core::engine_ids::YUGABYTE).unwrap();
    let declared = culprit_core::native_spec(owner)
        .archive_placeholder_sources()
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    let mut expected = culprit_yugabyte_provider::sources::ALL
        .iter()
        .map(|source| source.name)
        .collect::<std::collections::BTreeSet<_>>();
    expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
    assert_eq!(declared, expected);
}
#[tokio::test]
#[ignore = "requires the seeded disposable three-node cluster and CULPRIT_YSQL_CLUSTER_TEST=1"]
async fn live_cluster_telemetry_keeps_node_captures_in_distinct_namespaces() {
    use culprit_core::telemetry::*;
    let _fixture = CLUSTER_SOURCES.lock().await;
    let mut sources = Vec::new();
    for endpoint in [("CULPRIT_YSQL_CLUSTER_PORT_1", 55436), ("CULPRIT_YSQL_CLUSTER_PORT_2", 55437)] {
        let provider = binding(&cluster_spec(endpoint)).unwrap();
        for dataset in [SnapshotDataset::Settings, SnapshotDataset::RetainedPlans] {
            let request = CollectionRequest {
                subject: culprit_core::telemetry::CollectionSubject::Database,
                selection: CollectionSelection::plain_snapshot(dataset),
                budget: Default::default(),
            };
            let mut source = provider.telemetry_source(&request).unwrap();
            assert_eq!(source.query_count(), 0);
            let initial = source.describe().await.unwrap();
            let mut cursor = None;
            loop {
                let CollectionRead::Page { records, next_cursor } =
                    source.read_page(dataset.stream(), cursor.as_deref()).await.unwrap()
                else {
                    panic!()
                };
                assert!(records.iter().all(TelemetryRecord::is_valid));
                cursor = next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
            let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
            assert!(completed.observation.covers_request());
            if dataset == SnapshotDataset::Settings {
                sources.push((completed.logical_source_id().unwrap(), completed.captured_range().unwrap().scope_id));
            } else {
                let templates = serde_json::to_string(&source.read_metrics()).unwrap();
                assert!(templates.contains("yb_pg_stat_plans"));
                assert!(
                    !templates.contains("gv$yb_pg_stat_plans"),
                    "node-local exports must not relabel cluster cache rows"
                );
            }
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }
    assert_ne!(sources[0].0, sources[1].0);
    assert_ne!(sources[0].1, sources[1].1);
}

static CLUSTER_SOURCES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
fn cluster_spec((variable, default): (&str, u16)) -> ConnectionSpec {
    assert_eq!(std::env::var("CULPRIT_YSQL_CLUSTER_TEST").as_deref(), Ok("1"));
    let mut spec = ConnectionSpec {
        engine: Some(engine_ids::YUGABYTE),
        host: "127.0.0.1".into(),
        port: Some(std::env::var(variable).map_or(default, |port| port.parse().unwrap())),
        user: Some("culprit_cluster_monitor".into()),
        database: Some("culprit_cluster".into()),
        environment: Environment::Local,
        ..Default::default()
    };
    spec.options.insert("sslmode".into(), "disable".into());
    spec
}
