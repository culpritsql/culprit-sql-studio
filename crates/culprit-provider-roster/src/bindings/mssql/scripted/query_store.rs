//! Exercise Query Store tuning, history, and settings captures end to end through `MssqlBinding`.

use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_mssql::dataset::MssqlDataset;
use culprit_protocol::settings::{SettingDefaultSource, SettingObservation};

use super::*;
use crate::mssql::{EngineFact, MssqlFact};
use culprit_model::CaptureIdentity;
use culprit_model::runtime_measurement::{MeasurementValue, RuntimeMetricKey};
use culprit_model::{MeasurementScope, coverage::SourceState};
use culprit_mssql::{
    catalog::settings::SettingsCatalog,
    query_store::{
        options::fields as query_store_option_fields,
        runtime_fields::{MetricFields, fields as runtime_metric_fields},
    },
    workload_advice::{QueryStoreScope, capture::TuningSource},
};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

pub(super) fn clock_row(metadata: bool, at: &str) -> NativeRow {
    NativeRow::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(i64::from(metadata)))])
}

pub(super) fn azure_pressure_row() -> NativeRow {
    NativeRow::of(&[
        ("sample_at", Val::Text("2020-01-01T06:01:59Z".into())),
        ("engine_edition", Val::Int(5)),
        ("database_edition", Val::Text("General Purpose".into())),
        ("replica_id", Val::Null),
        ("replica_role", Val::Int(0)),
        ("avg_cpu_percent", Val::Float(10.0)),
        ("avg_data_io_percent", Val::Float(10.0)),
        ("avg_log_write_percent", Val::Float(10.0)),
        ("avg_memory_usage_percent", Val::Null),
        ("max_worker_percent", Val::Float(10.0)),
        ("max_session_percent", Val::Float(30.0)),
        ("xtp_storage_percent", Val::Float(0.0)),
        ("avg_instance_cpu_percent", Val::Float(10.0)),
        ("avg_instance_memory_percent", Val::Float(40.0)),
        ("cpu_limit", Val::Float(10.0)),
        ("dtu_limit", Val::Null),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
    ])
}

fn framed_settings(row: NativeRow) -> NativeRow {
    let mut columns = vec![
        ("culprit_settings_frame", Val::Int(1)),
        ("culprit_settings_database_id", Val::Int(7)),
        ("culprit_settings_database_name", Val::Text("shop".into())),
        ("culprit_settings_updateability", Val::Text("READ_WRITE".into())),
    ];
    columns.extend(row.columns().map(|(name, value)| (name, value.clone())));
    NativeRow::of(&columns)
}

pub(super) fn database_properties_row(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text(at.into())),
        ("metadata_visibility", Val::Int(1)),
        ("property_error_number", Val::Int(0)),
        ("selected_database_id", Val::Int(7)),
        ("selected_database", Val::Text("shop".into())),
        ("catalog_database_id", Val::Int(7)),
        ("native_engine_edition", Val::Int(3)),
        ("catalog_created_without_offset", Val::Text("2019-12-01T08:30:00.003".into())),
        ("local_role_state", Val::Int(1)),
        ("local_role_interface", Val::Null),
        ("local_role_observed_at", Val::Text(at.into())),
        ("local_role_error_number", Val::Null),
        ("local_role_catalog_id", Val::Int(7)),
        ("local_role_catalog_state", Val::Int(0)),
        ("local_role_metadata_visibility", Val::Int(1)),
        ("local_role_rows", Val::Null),
        ("local_role_replica_id", Val::Null),
        ("local_role_group_database_id", Val::Null),
        ("local_role_observer_replica_id", Val::Null),
        ("local_role_is_primary", Val::Null),
        ("database_name", Val::Text("shop".into())),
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

fn query_store_options_row(wait_capture: bool, capture_policy: bool) -> NativeRow {
    NativeRow::of(&[
        ("engine_edition", Val::Int(3)),
        ("tempdb", Val::Int(1)),
        ("log_bytes", Val::Int(1)),
        ("replicas", Val::Int(0)),
        ("no_secondary", Val::Int(0)),
        ("waits", Val::Int(i64::from(wait_capture))),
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
        ("wait_stats_capture_mode", if wait_capture { Val::Int(1) } else { Val::Null }),
        ("wait_stats_capture_mode_desc", if wait_capture { Val::Text("ON".into()) } else { Val::Null }),
        ("capture_policy_execution_count", if capture_policy { Val::Int(30) } else { Val::Null }),
        ("capture_policy_total_compile_cpu_time_ms", if capture_policy { Val::Int(1000) } else { Val::Null }),
        ("capture_policy_total_execution_cpu_time_ms", if capture_policy { Val::Int(100) } else { Val::Null }),
        ("capture_policy_stale_threshold_hours", if capture_policy { Val::Int(24) } else { Val::Null }),
    ])
}

pub(super) async fn drain_stream(source: &mut TelemetrySource, stream: TelemetryStream) -> Vec<TelemetryRecord> {
    let mut cursor = None;
    let mut records = Vec::new();
    loop {
        let CollectionRead::Page { records: page, next_cursor } =
            source.read_page(stream, cursor.as_deref()).await.unwrap()
        else {
            panic!("expected telemetry page on {stream:?}")
        };
        records.extend(page);
        cursor = next_cursor;
        if cursor.is_none() {
            return records;
        }
    }
}

#[tokio::test]
async fn tuning_capture_redacts_driver_decoded_query_hints_through_binding() {
    let roster = culprit_portable_roster::builtin_roster();
    let hint_text = "OPTION(USE HINT('fixture-private-canary'))";
    let hint_bytes = (hint_text.encode_utf16().count() * 2) as i64;
    let hint_row = |replica_group_id: i64| {
        NativeRow::of(&[
            ("query_hint_id", Val::Int(1)),
            ("query_id", Val::Int(3)),
            ("replica_group_id", Val::Int(replica_group_id)),
            ("source_bytes", Val::Int(hint_bytes)),
            ("query_hint_text", Val::Text(hint_text.into())),
            ("query_hint_failure_count", Val::Int(9_007_199_254_740_993)),
            ("last_query_hint_failure_reason_desc", Val::Null),
            ("native_source", Val::Int(-1)),
            ("native_source_name", Val::Text("USER".into())),
        ])
    };
    let replies = vec![
        Ok(vec![NativeRow::of(&[("edition", Val::Int(3))])]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z")]),
        Ok(vec![clock_row(true, "2020-01-01T06:00:00Z")]),
        Ok(vec![instance_pressure()]),
        Ok(vec![NativeRow::of(&[
            ("automatic_tuning", Val::Int(1)),
            ("recommendations", Val::Int(1)),
            ("query_store", Val::Int(1)),
            ("forcing_type", Val::Int(1)),
            ("runtime_replica", Val::Int(0)),
            ("hints", Val::Int(1)),
            ("hint_replica", Val::Int(1)),
            ("hint_source", Val::Int(1)),
            ("no_secondary", Val::Int(0)),
        ])]),
        Ok(vec![instance_pressure()]),
        Ok(vec![NativeRow::of(&[
            ("name", Val::Text("FORCE_LAST_GOOD_PLAN".into())),
            ("desired_state_desc", Val::Text("ON".into())),
            ("actual_state_desc", Val::Text("OFF".into())),
            ("reason_desc", Val::Text("DISABLED".into())),
        ])]),
        Ok(vec![instance_pressure()]),
        Ok(vec![]),
        Ok(vec![instance_pressure()]),
        Ok(vec![NativeRow::of(&[
            ("query_id", Val::Int(3)),
            ("plan_id", Val::Int(9)),
            ("force_failure_count", Val::Int(0)),
            ("last_force_failure_reason_desc", Val::Null),
            ("last_execution", Val::Text("2020-01-01T00:00:00Z".into())),
            ("forcing", Val::Text("MANUAL".into())),
        ])]),
        Ok(vec![instance_pressure()]),
        Ok(vec![hint_row(1), hint_row(2)]),
        Ok(vec![clock_row(true, "2020-01-01T06:00:01Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:02Z")]),
    ];
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::Tuning,
        ))),
        budget: CollectionBudget::default(),
    };
    let (mut source, _) = source(replies, &request, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.snapshot_read_context().unwrap().has_qualified_local_owner());
    assert!(description.target.database().unwrap().incarnation.is_none());
    let records = drain_stream(source.as_mut(), TelemetryStream::TuningObservations).await;
    let owner = roster.require(&description.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: "scripted-tuning-hints".into(), revision: None };
    let mut hint_keys = Vec::new();
    for record in records {
        let exported = ExportedRecord::new_in(&description, &capture, record, owner).unwrap();
        let serialized = serde_json::to_string(&exported).unwrap();
        assert!(!serialized.contains("fixture-private-canary"));
        assert_eq!(serde_json::from_str::<ExportedRecord>(&serialized).unwrap(), exported);
        if let TelemetryRecord::Tuning(obs) = &exported.record
            && let EngineFact::Mssql(MssqlFact::MssqlTuningQueryHint(hint)) = &obs.fact
        {
            assert_eq!(obs.source, TuningSource::Hints.source().name);
            assert_eq!(hint.failures, Counter::new(9_007_199_254_740_993));
            assert_eq!(hint.native_source, Some(-1));
            assert!(serialized.contains("9007199254740993"));
            hint_keys.push((obs.key(), hint.scope.clone()));
        }
    }
    assert_eq!(hint_keys.len(), 2);
    assert_ne!(hint_keys[0].0, hint_keys[1].0);
    assert_eq!(hint_keys[0].1, QueryStoreScope::ReplicaGroup { id: "1".into() });
    assert_eq!(hint_keys[1].1, QueryStoreScope::ReplicaGroup { id: "2".into() });
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn query_store_history_streams_runtime_and_wait_fragments_through_binding() {
    let roster = culprit_portable_roster::builtin_roster();
    let azure_platform = scripted::azure_metadata();
    let azure_authority = replace(
        &database_context(5),
        &[
            ("database_name", Val::Text("fixture".into())),
            ("catalog_database_name", Val::Text("fixture".into())),
            ("incarnation", Val::Text("logical".into())),
            ("physical_incarnation", Val::Text("physical".into())),
        ],
    );
    let history_options = NativeRow::of(&[
        ("engine_edition", Val::Int(5)),
        ("tempdb", Val::Int(1)),
        ("log_bytes", Val::Int(1)),
        ("replicas", Val::Int(1)),
        ("no_secondary", Val::Int(0)),
        ("waits", Val::Int(1)),
        ("metadata_visibility", Val::Int(1)),
        ("actual_state_desc", Val::Text("READ_WRITE".into())),
        ("readonly_reason", Val::Int(0)),
        ("query_capture_mode_desc", Val::Text("AUTO".into())),
        ("variants", Val::Int(1)),
        ("page_server_read_availability", Val::Int(0)),
        ("wait_stats_capture_mode_desc", Val::Text("ON".into())),
    ]);
    let interval_row = NativeRow::of(&[
        ("id", Val::Int(1)),
        ("starts", Val::Text("2020-01-01T06:00:00Z".into())),
        ("ends", Val::Text("2020-01-01T07:00:00Z".into())),
        ("has_older", Val::Int(1)),
        ("has_newer", Val::Int(1)),
    ]);
    let replica_row =
        NativeRow::of(&[("replica_group_id", Val::Int(1)), ("role_type", Val::Int(1)), ("replica_name", Val::Null)]);
    let upper_plan_row = NativeRow::of(&[("plan_id", Val::Int(4))]);

    let mut runtime_fields: Vec<(String, Val)> = vec![
        ("plan_id".into(), Val::Int(4)),
        ("replica_group_id".into(), Val::Int(1)),
        ("execution_type".into(), Val::Int(3)),
        ("count_executions".into(), Val::Int(9_007_199_254_740_993)),
        ("avg_duration".into(), Val::Float(1000.0)),
        ("last_duration".into(), Val::Int(1000)),
        ("min_duration".into(), Val::Int(1000)),
        ("max_duration".into(), Val::Int(1000)),
        ("stdev_duration".into(), Val::Float(0.0)),
        ("avg_cpu_time".into(), Val::Float(1500.0)),
        ("avg_logical_io_reads".into(), Val::Float(5.0)),
        ("avg_physical_io_reads".into(), Val::Float(0.0)),
        ("avg_rowcount".into(), Val::Float(1.0)),
        ("avg_dop".into(), Val::Float(1.0)),
        ("page_server_read_availability".into(), Val::Int(0)),
        ("avg_page_server_io_reads".into(), Val::Null),
        ("last_page_server_io_reads".into(), Val::Null),
        ("min_page_server_io_reads".into(), Val::Null),
        ("max_page_server_io_reads".into(), Val::Null),
        ("stdev_page_server_io_reads".into(), Val::Null),
        ("first_execution_at".into(), Val::Text("2020-01-01T06:00:00.1533333Z".into())),
        ("last_execution_at".into(), Val::Text("2020-01-01T06:00:01.3066667Z".into())),
        ("is_forced".into(), Val::Int(0)),
        ("query_id".into(), Val::Int(3)),
        ("context_settings_id".into(), Val::Int(5)),
        ("object_id".into(), Val::Int(0)),
        ("query_hash".into(), Val::Text("0123456789ABCDEF".into())),
        ("query_initial_compile_at".into(), Val::Text("2020-01-01T06:00:00Z".into())),
        ("definition_plan_id".into(), Val::Int(4)),
        ("plan_hash".into(), Val::Text("0011223344556677".into())),
        ("plan_initial_compile_at".into(), Val::Text("2020-01-01T06:00:00Z".into())),
    ];
    for (field, _) in runtime_metric_fields().iter().flat_map(MetricFields::columns) {
        if !runtime_fields.iter().any(|(name, _)| name == &field) {
            runtime_fields.push((field, Val::Null));
        }
    }
    let runtime_row =
        NativeRow::of(&runtime_fields.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>());
    let wait_row = NativeRow::of(&[
        ("plan_id", Val::Int(4)),
        ("replica_group_id", Val::Int(1)),
        ("execution_type", Val::Int(3)),
        ("wait_category", Val::Int(250)),
        ("wait_category_desc", Val::Text("Future wait category".into())),
        ("execution_type_desc", Val::Text("Aborted".into())),
        ("total_query_wait_time_ms", Val::Int(9_007_199_254_740_993)),
        ("avg_query_wait_time_ms", Val::Float(25.0)),
        ("min_query_wait_time_ms", Val::Int(10)),
        ("max_query_wait_time_ms", Val::Int(9_007_199_254_740_993)),
        ("last_query_wait_time_ms", Val::Int(9_007_199_254_740_993)),
        ("stdev_query_wait_time_ms", Val::Float(0.75)),
        ("query_id", Val::Int(3)),
        ("context_settings_id", Val::Int(5)),
        ("object_id", Val::Int(0)),
        ("query_hash", Val::Text("0123456789ABCDEF".into())),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("definition_plan_id", Val::Int(4)),
        ("plan_hash", Val::Text("0011223344556677".into())),
        ("plan_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
    ]);
    let query_sql = "SELECT 'private-query-literal'";
    let query_bytes = (query_sql.encode_utf16().count() * 2) as i64;
    let query_def_row = NativeRow::of(&[
        ("id", Val::Int(3)),
        ("family_variant_id", Val::Null),
        ("query_id", Val::Int(3)),
        ("context_settings_id", Val::Int(5)),
        ("object_id", Val::Int(0)),
        ("query_hash", Val::Text("0123456789ABCDEF".into())),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("source_bytes", Val::Int(query_bytes)),
        ("encrypted", Val::Bool(false)),
        ("restricted", Val::Bool(false)),
        ("payload", Val::Text(query_sql.into())),
    ]);
    let plan_xml = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT 'private-plan-literal'"/></Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let plan_bytes = (plan_xml.encode_utf16().count() * 2) as i64;
    let plan_def_row = NativeRow::of(&[
        ("id", Val::Int(4)),
        ("query_id", Val::Int(3)),
        ("context_settings_id", Val::Int(5)),
        ("object_id", Val::Int(0)),
        ("query_hash", Val::Text("0123456789ABCDEF".into())),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("definition_plan_id", Val::Int(4)),
        ("plan_hash", Val::Text("0011223344556677".into())),
        ("plan_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("engine_version", Val::Text("16.0.4135.4".into())),
        ("compatibility_level", Val::Int(160)),
        ("source_bytes", Val::Int(plan_bytes)),
        ("encrypted", Val::Bool(false)),
        ("restricted", Val::Bool(false)),
        ("payload", Val::Text(plan_xml.into())),
    ]);

    let replies = vec![
        // describe()
        Ok(vec![azure_platform]),
        Ok(vec![azure_authority.clone()]),
        Ok(vec![azure_pressure_row()]),
        Ok(vec![history_options.clone()]),
        Ok(vec![interval_row.clone()]),
        Ok(vec![replica_row.clone()]),
        Ok(vec![upper_plan_row.clone()]),
        // QueryRuntime
        Ok(vec![azure_pressure_row()]),
        Ok(vec![runtime_row]),
        // QueryWaits
        Ok(vec![azure_pressure_row()]),
        Ok(vec![wait_row]),
        // QueryDefinitions: pressure, lengths, payload
        Ok(vec![azure_pressure_row()]),
        Ok(vec![NativeRow::of(&[("id", Val::Int(3)), ("source_bytes", Val::Int(query_bytes))])]),
        Ok(vec![query_def_row]),
        // PlanDefinitions: pressure, lengths, payload
        Ok(vec![azure_pressure_row()]),
        Ok(vec![NativeRow::of(&[("id", Val::Int(4)), ("source_bytes", Val::Int(plan_bytes))])]),
        Ok(vec![plan_def_row]),
        // finish(): pressure + options, interval, replicas, upper_plan, authority
        Ok(vec![azure_pressure_row()]),
        Ok(vec![history_options]),
        Ok(vec![interval_row]),
        Ok(vec![replica_row]),
        Ok(vec![upper_plan_row]),
        Ok(vec![azure_authority]),
    ];
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::QueryHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T07:00:00Z".into(),
        },
        budget: CollectionBudget::default(),
    };
    let (mut source, _) = source(replies, &request, Some(1));
    let description = source.describe().await.unwrap();
    let owner = roster.require(&description.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: "scripted-query-history".into(), revision: None };

    let runtime_records = drain_stream(source.as_mut(), TelemetryStream::QueryRuntime).await;
    assert_eq!(runtime_records.len(), 1);
    let exported_runtime = ExportedRecord::new_in(&description, &capture, runtime_records[0].clone(), owner).unwrap();
    let TelemetryRecord::QueryRuntime(bound_runtime) = &exported_runtime.record else { panic!("runtime fragment") };
    assert!(bound_runtime.is_valid());
    assert_eq!(bound_runtime.executions, Counter::new(9_007_199_254_740_993));
    assert_eq!(bound_runtime.metric(&RuntimeMetricKey::Duration).unwrap().average, Some(1000.0));

    let wait_records = drain_stream(source.as_mut(), TelemetryStream::QueryWaits).await;
    assert_eq!(wait_records.len(), 1);
    let exported_wait = ExportedRecord::new_in(&description, &capture, wait_records[0].clone(), owner).unwrap();
    let TelemetryRecord::QueryWaits(bound_wait) = &exported_wait.record else { panic!("wait fragment") };
    assert!(bound_wait.is_valid());
    assert_eq!(bound_wait.category, "250");
    assert_eq!(bound_wait.total, Some(MeasurementValue::count(9_007_199_254_740_993)));
    assert_eq!(bound_wait.category_description.as_deref(), Some("Future wait category"));
    assert_eq!(bound_wait.outcome_description.as_deref(), Some("Aborted"));

    let query_defs = drain_stream(source.as_mut(), TelemetryStream::QueryDefinitions).await;
    assert_eq!(query_defs.len(), 1);
    let exported_query = ExportedRecord::new_in(&description, &capture, query_defs[0].clone(), owner).unwrap();
    assert!(!serde_json::to_string(&exported_query).unwrap().contains("private-query-literal"));

    let plan_defs = drain_stream(source.as_mut(), TelemetryStream::PlanDefinitions).await;
    assert_eq!(plan_defs.len(), 1);
    let exported_plan = ExportedRecord::new_in(&description, &capture, plan_defs[0].clone(), owner).unwrap();
    assert!(!serde_json::to_string(&exported_plan).unwrap().contains("private-plan-literal"));

    let completion = source.finish().await.unwrap();
    assert!(completion.is_verified(), "expected verified QueryHistory completion, got {completion:?}");
    assert!(matches!(completion, SourceCompletion::QueryHistory(_)));
    assert!(description.completed(completion).unwrap().is_some());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn settings_capture_exports_all_query_store_option_layouts_through_binding() {
    let roster = culprit_portable_roster::builtin_roster();
    let scoped_default_true = NativeRow::of(&[
        ("name", Val::Text("MAXDOP".into())),
        ("value_text", Val::Text("9007199254740993".into())),
        ("secondary_value_text", Val::Null),
        ("is_value_default", Val::Bool(true)),
    ]);
    let scoped_default_false = NativeRow::of(&[
        ("name", Val::Text("LEGACY_CARDINALITY_ESTIMATION".into())),
        ("value_text", Val::Text("0".into())),
        ("secondary_value_text", Val::Null),
        ("is_value_default", Val::Int(0)),
    ]);
    let scoped_default_unknown = NativeRow::of(&[
        ("name", Val::Text("PARAMETER_SNIFFING".into())),
        ("value_text", Val::Null),
        ("secondary_value_text", Val::Null),
    ]);
    let server_row = NativeRow::of(&[
        ("name", Val::Text("max degree of parallelism".into())),
        ("value", Val::Text("8".into())),
        ("value_in_use", Val::Text("0".into())),
    ]);

    for (waits, policy) in [(false, false), (true, false), (false, true), (true, true)] {
        let replies = vec![
            Ok(vec![NativeRow::of(&[("edition", Val::Int(3))])]),
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![authority("2020-01-01T06:00:00Z")]),
            Ok(vec![clock_row(true, "2020-01-01T06:00:00Z")]),
            Ok(vec![instance_pressure()]),
            Ok(vec![framed_settings(database_properties_row("2020-01-01T06:00:00Z"))]),
            Ok(vec![instance_pressure()]),
            Ok(vec![
                framed_settings(scoped_default_true.clone()),
                framed_settings(scoped_default_false.clone()),
                framed_settings(scoped_default_unknown.clone()),
            ]),
            Ok(vec![instance_pressure()]),
            Ok(vec![framed_settings(server_row.clone())]),
            Ok(vec![instance_pressure()]),
            Ok(vec![framed_settings(query_store_options_row(waits, policy))]),
            Ok(vec![clock_row(true, "2020-01-01T06:02:01Z")]),
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![authority("2020-01-01T06:02:02Z")]),
        ];
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
            budget: CollectionBudget::default(),
        };
        let (mut source, trace) = source(replies, &request, Some(1));
        let description = source.describe().await.unwrap();
        assert!(description.snapshot_read_context().unwrap().has_qualified_local_owner());
        assert!(description.target.database().unwrap().incarnation.is_none());
        let snapshot = description.observation.snapshot().unwrap();
        assert_eq!(snapshot.sources.len(), 4);
        assert!(snapshot.sources.iter().all(|coverage| coverage.state == SourceState::Collected));

        let records = drain_stream(source.as_mut(), TelemetryStream::SettingObservations).await;
        let owner = roster.require(&description.target.engine()).unwrap();
        let capture = CaptureIdentity { observation_id: format!("scripted-settings-{waits}-{policy}"), revision: None };
        let mut settings = Vec::with_capacity(records.len());
        for record in records {
            let exported = ExportedRecord::new_in(&description, &capture, record, owner).unwrap();
            assert_eq!(
                serde_json::from_slice::<ExportedRecord>(&serde_json::to_vec(&exported).unwrap()).unwrap(),
                exported
            );
            let TelemetryRecord::Setting(value) = exported.record else { panic!("setting record") };
            assert!(value.is_valid());
            assert!(!value.name.starts_with("culprit_settings_"));
            settings.push(value);
        }

        let broker = settings
            .iter()
            .find(|value| value.namespace == SettingsCatalog::Database.namespace() && value.name == "is_broker_enabled")
            .unwrap();
        assert_eq!(broker.default_source, SettingDefaultSource::Unknown);
        assert_eq!(broker.default_value, None);
        assert_eq!(broker.scope, MeasurementScope::Database);

        let maxdop = settings
            .iter()
            .find(|value| value.namespace == SettingsCatalog::Scoped.namespace() && value.name == "MAXDOP")
            .unwrap();
        assert_eq!(maxdop.value.as_deref(), Some("9007199254740993"));
        assert_eq!(maxdop.native_is_default, Some(true));
        assert_eq!(maxdop.default_source, SettingDefaultSource::NativeFlag);
        assert_eq!(maxdop.scope, MeasurementScope::Database);

        for (name, expected_flag) in [("LEGACY_CARDINALITY_ESTIMATION", Some(false)), ("PARAMETER_SNIFFING", None)] {
            let value = settings
                .iter()
                .find(|value| value.namespace == SettingsCatalog::Scoped.namespace() && value.name == name)
                .unwrap();
            assert_eq!(value.native_is_default, expected_flag, "{name}");
            assert_eq!(value.default_source, SettingDefaultSource::Unknown, "{name}");
            assert_eq!(value.default_value, None, "{name}");
        }

        let server_maxdop = settings
            .iter()
            .find(|value| {
                value.namespace == SettingsCatalog::Server.namespace() && value.name == "max degree of parallelism"
            })
            .unwrap();
        assert_eq!(server_maxdop.scope, MeasurementScope::Server);
        assert_eq!(server_maxdop.value.as_deref(), Some("8"));
        assert_eq!(server_maxdop.value_in_use.as_deref(), Some("0"));
        assert_eq!(server_maxdop.default_value.as_deref(), Some("0"));
        assert_eq!(server_maxdop.default_source, SettingDefaultSource::EngineSpec);

        let qs_settings: Vec<&SettingObservation> =
            settings.iter().filter(|value| value.namespace == SettingsCatalog::QueryStore.namespace()).collect();
        assert_eq!(qs_settings.len(), query_store_option_fields().count());
        for (name, nature) in query_store_option_fields() {
            let value = qs_settings.iter().find(|value| value.name == name).expect("declared native option alias");
            assert_eq!(value.nature, nature.into());
            assert_eq!(value.scope, MeasurementScope::Database);
            assert_eq!(value.default_value, None);
            assert_eq!(value.native_is_default, None);
            if name == "current_storage_size_mb" {
                assert_eq!(value.value.as_deref(), Some("9007199254740993"));
            }
            if name.starts_with("wait_stats_capture_mode") {
                assert_eq!(value.value.is_some(), waits, "{name}");
            }
            if name.starts_with("capture_policy_") {
                assert_eq!(value.value.is_some(), policy, "{name}");
            }
        }
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}
