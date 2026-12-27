//! Composed Azure SQL resource-sample, pool-measurement and pool-settings binding tests through `MssqlBinding`.
use super::super::MssqlBinding;
use super::harness::{binding, compose, denied, extend, route_probe, scan_options};
use culprit_core::{
    ResourceSample,
    telemetry::{
        CollectionRead, CollectionRequest, CollectionSelection, NativeResourceReplicaRole, ResourceSampleRecord,
        SourceCompletion, TelemetryRecord,
    },
};
use culprit_model::MeasurementScope;
use culprit_model::{
    NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    resources::{DataIoAccounting, ResourceLimitBasis, ResourceStatistic, ResourceUnit},
};
use culprit_mssql::resources::readable_history::MssqlResourceReplicaRole;
use culprit_mssql::{
    resources::pool::settings::{MSSQL_POOL_SETTING_NAMES, bounded_budget as pool_settings_budget},
    row::{NativeRow, Val},
};
use culprit_mssql_provider::native_test_support::scripted::{self, pool_member, replace};
use culprit_portable_roster::engine_ids;
use culprit_protocol::settings::SettingNature;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
use culprit_provider_contract::{ProviderReads, TelemetryProvider, TelemetryRequest};
use std::sync::Arc;

fn db_resource_row(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("sample_at", Val::Text(at.into())),
        ("engine_edition", Val::Int(5)),
        ("database_edition", Val::Text("General Purpose".into())),
        ("replica_id", Val::Null),
        ("replica_role", Val::Int(0)),
        ("avg_cpu_percent", Val::Float(0.0)),
        ("avg_data_io_percent", Val::Float(20.0)),
        ("avg_log_write_percent", Val::Float(90.0)),
        ("avg_memory_usage_percent", Val::Null),
        ("max_worker_percent", Val::Float(55.0)),
        ("max_session_percent", Val::Float(30.0)),
        ("xtp_storage_percent", Val::Float(0.0)),
        ("avg_instance_cpu_percent", Val::Float(70.0)),
        ("avg_instance_memory_percent", Val::Float(40.0)),
        ("cpu_limit", Val::Float(10.0)),
        ("dtu_limit", Val::Null),
    ])
}

fn pool_resource_row(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("sample_at", Val::Text(at.into())),
        ("avg_cpu_percent", Val::Float(0.0)),
        ("avg_data_io_percent", Val::Null),
        ("avg_log_write_percent", Val::Float(70.0)),
        ("max_worker_percent", Val::Float(35.0)),
        ("max_session_percent", Val::Float(40.0)),
        ("avg_instance_memory_percent", Val::Float(65.0)),
        ("avg_instance_cpu_percent", Val::Float(80.0)),
        ("avg_edtu_percent", Val::Float(0.0)),
        ("instance_vcores", Val::Float(8.0)),
        ("used_storage_mb", Val::Int(512)),
        ("allocated_storage_mb", Val::Int(768)),
        ("storage_limit_mb", Val::Int(1024)),
        ("used_storage_percent", Val::Float(50.0)),
        ("allocated_storage_percent", Val::Float(75.0)),
    ])
}

async fn acquire_azure_resources(rows: Vec<NativeRow>) -> Vec<ResourceSample> {
    let handler: scripted::ScanHandler = Arc::new(move |sql, _params, _limit| {
        if let Some(reply) = route_probe(sql, 5, "shop") {
            return reply;
        }
        if sql.contains("sys.dm_db_resource_stats") {
            return (Ok(rows.clone()), None);
        }
        (denied(), None)
    });
    let driver = binding("fixture.invalid", handler);
    let snapshot = compose(driver.acquire("shop", &scan_options()).await.unwrap());
    assert_eq!(driver.source_shutdown(), SourceShutdown::Quiescent);
    snapshot.resources
}

#[tokio::test]
async fn azure_scan_composes_resource_samples_replica_roles_and_deployment_basis_without_borrowing_replica_id() {
    let primary = db_resource_row("2020-01-01T06:00:15.1533333Z");
    let displayed = acquire_azure_resources(vec![primary]).await.remove(0);
    let exported = displayed.measurement.as_deref().unwrap();
    assert!(exported.is_valid());
    assert_eq!(displayed.data_io_accounting, DataIoAccounting::DataFiles);
    assert_eq!(displayed.data_io_accounting, exported.data_io_accounting);
    assert_eq!(displayed.at, "2020-01-01T06:00:15.153333300Z");
    assert_eq!(displayed.at, exported.at);
    assert_eq!(exported.metrics.len(), 11);
    assert_eq!(exported.replica_id, None);
    assert_eq!(
        exported.replica_role,
        Some(NativeResourceReplicaRole::MssqlDbResourceStats(MssqlResourceReplicaRole::Primary))
    );
    let metric =
        |key: &str, scope| exported.metrics.iter().find(|metric| metric.key == key && metric.scope == scope).unwrap();
    assert_eq!(displayed.cpu_pct, Some(0.0));
    assert_eq!(displayed.cpu_pct, metric("cpu", MeasurementScope::Database).value);
    assert_eq!(displayed.data_io_pct, metric("data-io", MeasurementScope::Database).value);
    assert_eq!(displayed.log_write_pct, metric("log-write", MeasurementScope::Database).value);
    assert_eq!(displayed.memory_pct, None);
    assert_eq!(displayed.workers_pct, metric("workers", MeasurementScope::Database).value);
    assert_eq!(metric("workers", MeasurementScope::Database).statistic, ResourceStatistic::Maximum);
    assert_eq!(metric("cpu", MeasurementScope::Server).period_ms, Some(60_000));
    assert_eq!(metric("xtp-storage", MeasurementScope::Database).limit_basis, ResourceLimitBasis::PoolLimit);
    assert_eq!(metric("cpu-limit", MeasurementScope::Database).unit, ResourceUnit::Cores);

    for role in [0, 1, 2, 3] {
        let row = replace(
            &db_resource_row("2020-01-01T06:00:15Z"),
            &[
                ("replica_role", Val::Int(role)),
                ("replica_id", Val::Text("f0c14b54-c8bc-4e56-af8c-cf991caa9401".into())),
            ],
        );
        let sample = acquire_azure_resources(vec![row]).await.remove(0);
        let measurement = sample.measurement.as_deref().unwrap();
        assert_eq!(measurement.replica_id, None, "profile ReplicaID does not bind an earlier row");
        assert_eq!(
            measurement.replica_role,
            Some(NativeResourceReplicaRole::MssqlDbResourceStats(
                MssqlResourceReplicaRole::from_native_code(role).unwrap()
            ))
        );
        let encoded = serde_json::to_string(&sample).unwrap();
        assert!(!encoded.contains("f0c14b54-c8bc-4e56-af8c-cf991caa9401"));
        let decoded: ResourceSample = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.measurement.as_deref(), Some(measurement));
        assert_eq!(decoded.measurement.as_ref().unwrap().metrics.len(), 11);
    }

    let unknown_role = replace(&db_resource_row("2020-01-01T06:00:15Z"), &[("replica_role", Val::Null)]);
    let sample = acquire_azure_resources(vec![unknown_role]).await.remove(0);
    assert_eq!(sample.measurement.as_deref().unwrap().replica_role, None);
    assert_eq!(sample.measurement.as_deref().unwrap().replica_id, None);

    for (database_edition, replica, expected) in [
        (Val::Text("Hyperscale".into()), Val::Null, DataIoAccounting::ComputeLocalSsd),
        (Val::Null, Val::Text("91487244-730d-4b83-8e49-d482241c7288".into()), DataIoAccounting::ComputeLocalSsd),
        (Val::Text("General Purpose".into()), Val::Null, DataIoAccounting::DataFiles),
        (Val::Null, Val::Null, DataIoAccounting::Unknown),
    ] {
        let row = replace(
            &db_resource_row("2020-01-01T06:00:15Z"),
            &[("database_edition", database_edition), ("replica_id", replica)],
        );
        let sample = acquire_azure_resources(vec![row]).await.remove(0);
        assert_eq!(sample.data_io_accounting, expected);
        assert_eq!(sample.measurement.as_deref().unwrap().data_io_accounting, expected);
    }
}

#[tokio::test]
async fn pool_resource_history_and_settings_bind_shared_measurements_and_setting_observations() {
    let inventory = NativeRow::of(&[
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("available_from", Val::Text("2020-01-01T05:00:00Z".into())),
        ("available_until", Val::Text("2020-01-01T06:02:00Z".into())),
        ("selected_count", Val::Int(1)),
        ("retained_count", Val::Int(240)),
        ("replica_role", Val::Int(0)),
        ("selected_first", Val::Text("2020-01-01T06:00:15Z".into())),
        ("selected_last", Val::Text("2020-01-01T06:00:15Z".into())),
    ]);
    let pool_subject = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: engine_ids::MSSQL,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("fixture-server").qualified("kind", "azure-sql-logical-server"),
            native: NativeIdentity::new("fixture-pool"),
        },
    };
    let history_request = CollectionRequest {
        subject: pool_subject.clone(),
        selection: CollectionSelection::ResourceHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
        },
        budget: CollectionBudget::default(),
    };
    let pool_with_hyperscale_member = extend(
        &pool_resource_row("2020-01-01T06:00:15Z"),
        &[
            ("engine_edition", Val::Int(5)),
            ("database_edition", Val::Text("Hyperscale".into())),
            ("replica_id", Val::Text("91487244-730d-4b83-8e49-d482241c7288".into())),
        ],
    );
    let (driver, trace) = scripted::provider(
        "fixture.invalid",
        1433,
        None,
        vec![
            Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])]),
            Ok(vec![pool_member()]),
            Ok(vec![inventory.clone()]),
            Ok(vec![pool_member()]),
            Ok(vec![pool_with_hyperscale_member]),
            Ok(vec![pool_member()]),
            Ok(vec![inventory]),
        ],
    )
    .unwrap();
    let mut source = MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(&history_request)).unwrap();
    let description = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap()
    else {
        panic!("expected pool sample page")
    };
    assert!(next_cursor.is_none());
    let TelemetryRecord::ResourceSample(ResourceSampleRecord::Portable(sample)) = &records[0] else {
        panic!("expected portable pool sample")
    };
    assert!(sample.is_valid());
    assert_eq!(sample.data_io_accounting, DataIoAccounting::Unknown);
    assert!(sample.replica_id.is_none());
    assert!(sample.replica_role.is_none());
    let metric = |key: &str| sample.metrics.iter().find(|metric| metric.key == key).unwrap();
    assert!(metric("cpu").describes_subject(description.target.measurement_scope()));
    assert!(!metric("instance_memory").describes_subject(description.target.measurement_scope()));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);

    let member = |at: &str| {
        replace(
            &pool_member(),
            &[
                ("incarnation", Val::Text("11111111-1111-1111-1111-111111111111".into())),
                ("physical_incarnation", Val::Text("22222222-2222-2222-2222-222222222222".into())),
                ("observed_at", Val::Text(at.into())),
            ],
        )
    };
    let point = extend(
        &member("2020-01-01T06:00:02Z"),
        &[
            ("selected_database_id", Val::Int(7)),
            ("database_id", Val::Int(7)),
            ("min_cpu", Val::Int(0)),
            ("max_cpu", Val::Int(80)),
            ("cap_cpu", Val::Int(100)),
            ("min_memory", Val::Null),
            ("max_memory", Val::Int(75)),
            ("pool_max_io", Val::Int(2048)),
        ],
    );
    let layout: Vec<NativeRow> = MSSQL_POOL_SETTING_NAMES
        .into_iter()
        .map(|name| {
            NativeRow::of(&[
                ("name", Val::Text(name.into())),
                ("system_type_id", Val::Int(if matches!(name, "min_cpu" | "max_cpu" | "cap_cpu") { 48 } else { 56 })),
            ])
        })
        .collect();
    let quiet_admission = extend(
        &replace(
            &db_resource_row("2020-01-01T06:00:00Z"),
            &[
                ("avg_cpu_percent", Val::Float(10.0)),
                ("avg_data_io_percent", Val::Float(10.0)),
                ("avg_log_write_percent", Val::Float(10.0)),
                ("max_worker_percent", Val::Float(10.0)),
                ("avg_instance_cpu_percent", Val::Float(10.0)),
            ],
        ),
        &[("observed_at", Val::Text("2020-01-01T06:00:01Z".into()))],
    );
    let clock =
        |at: &str| NativeRow::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(0))]);
    let (driver, trace) = scripted::provider(
        "fixture.invalid",
        1433,
        Some(1),
        vec![
            Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])]),
            Ok(vec![member("2020-01-01T06:00:00Z")]),
            Ok(vec![clock("2020-01-01T06:00:01Z")]),
            Ok(vec![quiet_admission]),
            Ok(layout),
            Ok(vec![point]),
            Ok(vec![clock("2020-01-01T06:00:03Z")]),
            Ok(vec![member("2020-01-01T06:00:04Z")]),
        ],
    )
    .unwrap();
    let settings_request = CollectionRequest {
        subject: pool_subject,
        selection: culprit_core::facts::mssql::resource_pool_settings_selection(),
        budget: pool_settings_budget(&CollectionBudget::default()),
    };
    let mut source = MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(&settings_request)).unwrap();
    let _description = source.describe().await.unwrap();
    let mut records = Vec::new();
    let mut cursor = None;
    loop {
        let CollectionRead::Page { records: page, next_cursor } =
            source.read_page(TelemetryStream::SettingObservations, cursor.as_deref()).await.unwrap()
        else {
            panic!("expected pool settings page")
        };
        records.extend(page);
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    let settings: Vec<_> = records
        .into_iter()
        .map(|record| match record {
            TelemetryRecord::Setting(row) => row,
            other => panic!("expected setting observation, got {other:?}"),
        })
        .collect();
    assert_eq!(settings.len(), 6);
    assert_eq!(settings[0].value.as_deref(), Some("0"));
    assert_eq!(settings[3].value, None);
    assert_eq!(settings[5].unit.as_deref(), Some("io-operations-per-second"));
    assert!(settings.iter().all(|row| row.scope == MeasurementScope::Pool
        && row.nature == SettingNature::Configuration
        && row.value_in_use.is_none()
        && row.pending_restart.is_none()));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}
