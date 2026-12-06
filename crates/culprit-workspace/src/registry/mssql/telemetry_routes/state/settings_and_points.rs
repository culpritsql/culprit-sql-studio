use super::super::*;
use super::fixtures::*;
use culprit_mssql::catalog::settings::bounded_budget as settings_budget;

fn framed_settings_row(row: NativeRow) -> NativeRow {
    let control = NativeRow::of(&[
        ("culprit_settings_frame", Val::Int(1)),
        ("culprit_settings_database_id", Val::Int(7)),
        ("culprit_settings_database_name", Val::Text("shop".into())),
        ("culprit_settings_updateability", Val::Text("READ_WRITE".into())),
    ]);
    let columns = control.columns().chain(row.columns()).map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    NativeRow::of(&columns)
}

fn boxed_settings_replies() -> Replies {
    let properties = replace(
        &database_properties_row("2020-01-01T06:02:00Z"),
        &[
            ("selected_database_id", Val::Int(7)),
            ("catalog_database_id", Val::Int(7)),
            ("local_role_catalog_id", Val::Int(7)),
            ("database_name", Val::Text("shop".into())),
            ("selected_database", Val::Text("shop".into())),
        ],
    );
    let mut rows = vec![
        Ok(vec![edition(3)]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![local_authority(3, "2020-01-01T06:00:00Z", true)]),
        Ok(vec![clock(true, "2020-01-01T06:00:00Z")]),
    ];
    for row in [properties, scoped_setting_row(), server_setting_row(), query_store_options_row()] {
        rows.push(Ok(vec![instance_pressure()]));
        rows.push(Ok(vec![framed_settings_row(row)]));
    }
    rows.extend([
        Ok(vec![clock(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![local_authority(3, "2020-01-01T06:02:02Z", true)]),
    ]);
    rows
}

#[tokio::test]
async fn boxed_azure_and_profiled_settings_compose_export_and_safety_acquisition_headers() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: settings_budget(&CollectionBudget::default()),
    };

    let (mut boxed, _) = source(boxed_settings_replies(), &request, Some(1));
    let description = boxed.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let rows = drain_stream(boxed.as_mut(), TelemetryStream::SettingObservations).await;
    for row in &rows {
        export_roundtrip(&description, "local-settings", row.clone());
    }
    assert_eq!(boxed.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(boxed.close().await, SourceShutdown::Quiescent);

    // Null value/default produces SettingObservation whose to_mssql_setting() is None.
    let mut null_scoped = boxed_settings_replies();
    null_scoped[8] = Ok(vec![framed_settings_row(replace(
        &scoped_setting_row(),
        &[("value_text", Val::Null), ("is_value_default", Val::Null)],
    ))]);
    let (mut null_src, _) = source(null_scoped, &request, Some(1));
    null_src.describe().await.unwrap();
    let rows = drain_stream(null_src.as_mut(), TelemetryStream::SettingObservations).await;
    let TelemetryRecord::Setting(value) = rows
        .iter()
        .find(|row| matches!(row, TelemetryRecord::Setting(v) if v.namespace == "sys.database_scoped_configurations"))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(value.value, None);
    assert_eq!(value.native_is_default, None);
    assert!(value.to_mssql_setting().is_none());
    assert_eq!(null_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(null_src.close().await, SourceShutdown::Quiescent);

    // Profiled Settings via builtin safety emits NativeSettingsContext and blocks retired buffered pages.
    let admission = builtin_baseline_admission(&request, || true);
    let (mut profiled, _) = safety_source(boxed_settings_replies(), &request, &admission, Some(1));
    let description = profiled.describe().await.unwrap();
    assert!(description.partition_is_consistent());
    assert_eq!(
        description.observation.snapshot_settings_context(),
        Some(&NativeSettingsContext { format: NativeSettingsFormat::MssqlSettings, version: "16".into() })
    );
    assert_eq!(description.observation.snapshot_acquisition_context().unwrap().database_writable, Some(true));
    assert!(!drain_stream(profiled.as_mut(), TelemetryStream::SettingObservations).await.is_empty());
    assert_eq!(profiled.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(profiled.close().await, SourceShutdown::Quiescent);

    let (mut retired, trace) = safety_source(boxed_settings_replies(), &request, &admission, Some(1));
    retired.describe().await.unwrap();
    let dispatches = retired.query_count();
    trace.change_generation_at(dispatches);
    assert_eq!(
        CollectionStop::from_error(&retired.read_page(TelemetryStream::SettingObservations, None).await.unwrap_err()),
        CollectionStop::SourceChanged
    );
    assert_eq!(retired.query_count(), dispatches, "a buffered page cannot renew the retired socket");
    assert_eq!(retired.close().await, SourceShutdown::Quiescent);

    // Azure SQL Settings paginates 46 distinct ExportedRecord IDs across multiple pages.
    let mut azure_rows =
        vec![Ok(vec![edition(5)]), Ok(vec![azure_identity()]), Ok(vec![clock(true, "2020-01-01T06:02:00Z")])];
    for row in [database_properties_row("2020-01-01T06:02:00Z"), scoped_setting_row(), query_store_options_row()] {
        azure_rows.extend([Ok(vec![azure_pressure(false)]), Ok(vec![row])]);
    }
    azure_rows.extend([Ok(vec![clock(true, "2020-01-01T06:02:01Z")]), Ok(vec![azure_identity()])]);
    let paged_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: CollectionBudget { page_rows: 32, ..Default::default() },
    };
    let (mut azure, _) = source(azure_rows, &paged_req, Some(1));
    let description = azure.describe().await.unwrap();
    let mut records = Vec::new();
    let mut cursor = None;
    let mut pages = 0;
    loop {
        let CollectionRead::Page { records: page, next_cursor } =
            azure.read_page(TelemetryStream::SettingObservations, cursor.as_deref()).await.unwrap()
        else {
            panic!()
        };
        pages += 1;
        records.extend(page);
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert!(pages > 1);
    let ids = records
        .iter()
        .map(|row| export_roundtrip(&description, "settings-fixture", row.clone()).record_id.unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), 46);
    assert_eq!(azure.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(azure.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn azure_operational_missing_indexes_cache_summary_and_tuning_compose_exports() {
    let configured_identity = extend(
        &azure_identity(),
        &[
            ("configured_log_database_id", Val::Int(7)),
            ("configured_log_group_id", Val::Int(12)),
            ("configured_log_workload_group", Val::Int(9_007_199_254_740_993)),
            ("configured_log_resource_pool", Val::Int(0)),
            ("configured_log_instance", Val::Null),
            ("configured_log_observed_at", Val::Text("2020-01-01T06:01:59Z".into())),
        ],
    );
    let mut op_replies = vec![
        Ok(vec![NativeRow::of(&[("edition", Val::Int(5)), ("configured_log_rate_capability", Val::Int(1))])]),
        Ok(vec![configured_identity]),
        Ok(vec![database_properties_row("2020-01-01T06:02:00Z")]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![space_row()]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![space_row(), file_row()]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![sequence_row()]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![storage_io_row()]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![queue_row()]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![queue_row()]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![version_store_row()]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![pvs_layout(5, 12, 1, 1)]),
        Ok(vec![NativeRow::of(&[("adr", Val::Int(0))])]),
        Ok(vec![clock(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![azure_identity()]),
    ];
    let op_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget { page_rows: 2, ..Default::default() },
    };
    let (mut op_src, _) = source(std::mem::take(&mut op_replies), &op_req, Some(1));
    let description = op_src.describe().await.unwrap();
    let records = drain_stream(op_src.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(records.len(), 12);
    let exported =
        records.into_iter().map(|row| export_roundtrip(&description, "azure-operational", row)).collect::<Vec<_>>();
    assert!(exported.iter().any(|row| matches!(
        &row.record,
        TelemetryRecord::Operational(Observation {
            body: ObservationBody::Sequence(seq),
            ..
        }) if seq.current == "9007199254740993"
    )));
    assert!(exported.iter().any(|row| matches!(
        &row.record,
        TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::ConfiguredLogRateLimits(point)
            )),
            ..
        }) if point.workload_group_bytes_per_second.as_deref() == Some("9007199254740993")
    )));
    assert_eq!(op_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(op_src.close().await, SourceShutdown::Quiescent);

    // Local MissingIndexes emits SnapshotCaptureHeader::LocalResource { database_writable: true }.
    let authority = |at: &str| {
        replace(
            &local_authority(3, at, true),
            &[("selected_database_id", Val::Int(5)), ("catalog_database_id", Val::Int(5))],
        )
    };
    let mi_replies = vec![
        Ok(vec![edition(3)]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:02:00Z")]),
        Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
        Ok(vec![instance_pressure()]),
        Ok(vec![missing_index_row()]),
        Ok(vec![]),
        Ok(vec![clock(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:02:02Z")]),
    ];
    let mi_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::MissingIndexes)),
        budget: CollectionBudget::default(),
    };
    let (mut mi_src, _) = source(mi_replies, &mi_req, Some(1));
    let description = mi_src.describe().await.unwrap();
    assert!(matches!(
        description.observation,
        SourceObservation::Snapshot {
            header: Some(SnapshotCaptureHeader::LocalResource { database_writable: true }),
            scope: None,
            ..
        }
    ));
    let rows = drain_stream(mi_src.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(rows.len(), 1);
    let TelemetryRecord::Operational(row) = &rows[0] else { panic!() };
    assert!(row.is_valid());
    assert_eq!(mi_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(mi_src.close().await, SourceShutdown::Quiescent);

    // PlanCacheSummary paginates 6 records across page_rows=2 and exports cleanly.
    let cache_replies = vec![
        Ok(vec![edition(5)]),
        Ok(vec![azure_identity()]),
        Ok(vec![clock(false, "2020-01-01T06:02:00Z")]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![cache_summary_row()]),
        Ok(vec![clock(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![azure_identity()]),
    ];
    let cache_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::PlanCacheSummary)),
        budget: CollectionBudget { page_rows: 2, ..Default::default() },
    };
    let (mut cache_src, _) = source(cache_replies, &cache_req, Some(1));
    let description = cache_src.describe().await.unwrap();
    let rows = drain_stream(cache_src.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(rows.len(), 6);
    for row in rows {
        export_roundtrip(&description, "cache-fixture", row);
    }
    assert_eq!(cache_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(cache_src.close().await, SourceShutdown::Quiescent);

    // Tuning preserves successful siblings and exports TuningObservations.
    let tuning_replies = vec![
        Ok(vec![edition(5)]),
        Ok(vec![azure_identity()]),
        Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![tuning_layout_row()]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![tuning_option_row()]),
        Ok(vec![azure_pressure(false)]),
        Err(ScriptError::Source(Error::new(ErrorCode::PermissionDenied, "fixture denied"))),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![tuning_forced_row()]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![]),
        Ok(vec![clock(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![azure_identity()]),
    ];
    let tuning_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::Tuning)),
        budget: CollectionBudget::default(),
    };
    let (mut tuning_src, _) = source(tuning_replies, &tuning_req, Some(1));
    let description = tuning_src.describe().await.unwrap();
    let rows = drain_stream(tuning_src.as_mut(), TelemetryStream::TuningObservations).await;
    assert_eq!(rows.len(), 2);
    for row in rows {
        export_roundtrip(&description, "tuning-fixture", row);
    }
    assert_eq!(tuning_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(tuning_src.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn buffered_snapshot_lifecycle_never_reopens_closed_or_failed_work_or_repeats_verification() {
    let wait_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::WaitCounters)),
        budget: CollectionBudget::default(),
    };
    let empty_waits = || -> Replies {
        vec![
            Ok(vec![edition(5)]),
            Ok(vec![azure_identity()]),
            Ok(vec![clock(false, "2020-01-01T06:02:00Z")]),
            Ok(vec![azure_pressure(false)]),
            Ok(vec![]),
            Ok(vec![clock(false, "2020-01-01T06:02:01Z")]),
            Ok(vec![azure_identity()]),
        ]
    };

    let (mut source, _) = source(empty_waits(), &wait_req, Some(1));
    source.describe().await.unwrap();
    let calls = source.query_count();
    assert!(source.finish().await.is_err(), "drain the explicit empty page before verification");
    assert_eq!(source.query_count(), calls);
    source.read_page(TelemetryStream::WaitCounterSamples, None).await.unwrap();
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    let calls = source.query_count();
    assert!(source.finish().await.is_err());
    assert!(source.describe().await.is_err());
    assert!(source.read_page(TelemetryStream::WaitCounterSamples, None).await.is_err());
    assert_eq!(source.query_count(), calls);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), calls);

    let (mut closed, _) = super::super::source(empty_waits(), &wait_req, Some(1));
    assert_eq!(closed.close().await, SourceShutdown::Quiescent);
    assert!(closed.describe().await.is_err());
    assert_eq!(closed.query_count(), 0);

    // Retiring description mid-future does not authorize a second describe or verification.
    let op_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget::default(),
    };
    let (mut paused, trace) = super::super::source(vec![], &op_req, Some(1));
    trace.pause_on_query(1);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), paused.describe()).await.is_err());
    assert_eq!(paused.query_count(), 1);
    assert!(paused.describe().await.is_err());
    assert!(paused.finish().await.is_err());
    assert_eq!(paused.query_count(), 1);
    assert_eq!(paused.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}
