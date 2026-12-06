//! Composed SQL Server settings routes through the installed `MssqlBinding`.
use super::MssqlBinding;
use culprit_core::{MeasurementScope, TelemetryProvider, telemetry::*};
use culprit_mssql::{
    catalog::settings::bounded_budget as settings_budget,
    row::{NativeRow, Val},
};
use culprit_mssql_provider::native_test_support::scripted::{
    self, ScriptError, database_context, instance_epoch, instance_metadata, instance_pressure, replace,
};

fn edition(value: i64) -> NativeRow {
    NativeRow::of(&[("edition", Val::Int(value))])
}

fn clock(at: &str) -> NativeRow {
    NativeRow::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(1))])
}

fn local_authority(at: &str) -> NativeRow {
    replace(
        &database_context(3),
        &[("observed_at", Val::Text(at.into())), ("updateability", Val::Text("READ_WRITE".into()))],
    )
}

fn framed(row: NativeRow) -> NativeRow {
    let control = NativeRow::of(&[
        ("culprit_settings_frame", Val::Int(1)),
        ("culprit_settings_database_id", Val::Int(7)),
        ("culprit_settings_database_name", Val::Text("shop".into())),
        ("culprit_settings_updateability", Val::Text("READ_WRITE".into())),
    ]);
    let columns = control.columns().chain(row.columns()).map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    NativeRow::of(&columns)
}

fn database_properties_row() -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("metadata_visibility", Val::Int(1)),
        ("property_error_number", Val::Int(0)),
        ("selected_database_id", Val::Int(7)),
        ("selected_database", Val::Text("shop".into())),
        ("catalog_database_id", Val::Int(7)),
        ("native_engine_edition", Val::Int(3)),
        ("catalog_created_without_offset", Val::Text("2019-12-01T08:30:00.003".into())),
        ("local_role_state", Val::Int(1)),
        ("local_role_interface", Val::Null),
        ("local_role_observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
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

fn scoped_rows() -> Vec<NativeRow> {
    vec![
        framed(NativeRow::of(&[
            ("name", Val::Text("MAXDOP".into())),
            ("value_text", Val::Text("9007199254740993".into())),
            ("secondary_value_text", Val::Null),
            ("is_value_default", Val::Bool(true)),
        ])),
        framed(NativeRow::of(&[
            ("name", Val::Text("LEGACY_CARDINALITY_ESTIMATION".into())),
            ("value_text", Val::Text("0".into())),
            ("secondary_value_text", Val::Null),
            ("is_value_default", Val::Int(0)),
        ])),
    ]
}

fn old_layout_scoped_rows() -> Vec<NativeRow> {
    vec![framed(NativeRow::of(&[
        ("name", Val::Text("MAXDOP".into())),
        ("value_text", Val::Null),
        ("secondary_value_text", Val::Null),
    ]))]
}

fn server_row() -> NativeRow {
    NativeRow::of(&[
        ("name", Val::Text("max degree of parallelism".into())),
        ("value", Val::Text("8".into())),
        ("value_in_use", Val::Text("0".into())),
    ])
}

fn query_store_options_row(waits: bool, policy: bool) -> NativeRow {
    NativeRow::of(&[
        ("engine_edition", Val::Int(3)),
        ("tempdb", Val::Int(1)),
        ("log_bytes", Val::Int(1)),
        ("replicas", Val::Int(0)),
        ("waits", Val::Int(i64::from(waits))),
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
        ("wait_stats_capture_mode", if waits { Val::Int(1) } else { Val::Null }),
        ("wait_stats_capture_mode_desc", if waits { Val::Text("ON".into()) } else { Val::Null }),
        ("capture_policy_execution_count", if policy { Val::Int(30) } else { Val::Null }),
        ("capture_policy_total_compile_cpu_time_ms", if policy { Val::Int(1000) } else { Val::Null }),
        ("capture_policy_total_execution_cpu_time_ms", if policy { Val::Int(100) } else { Val::Null }),
        ("capture_policy_stale_threshold_hours", if policy { Val::Int(24) } else { Val::Null }),
    ])
}

fn replies(scoped: Vec<NativeRow>, waits: bool, policy: bool) -> Vec<std::result::Result<Vec<NativeRow>, ScriptError>> {
    vec![
        Ok(vec![edition(3)]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![local_authority("2020-01-01T06:00:00Z")]),
        Ok(vec![clock("2020-01-01T06:00:00Z")]),
        Ok(vec![instance_pressure()]),
        Ok(vec![framed(database_properties_row())]),
        Ok(vec![instance_pressure()]),
        Ok(scoped),
        Ok(vec![instance_pressure()]),
        Ok(vec![framed(server_row())]),
        Ok(vec![instance_pressure()]),
        Ok(vec![framed(query_store_options_row(waits, policy))]),
        Ok(vec![clock("2020-01-01T06:02:01Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![local_authority("2020-01-01T06:02:02Z")]),
    ]
}

fn export_roundtrip(description: &CollectionDescription, id: &str, record: TelemetryRecord) -> ExportedRecord {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&description.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: id.into(), revision: None };
    let exported = ExportedRecord::new_in(description, &capture, record, owner).unwrap();
    let wire = serde_json::to_vec(&exported).unwrap();
    assert_eq!(serde_json::from_slice::<ExportedRecord>(&wire).unwrap(), exported);
    exported
}

async fn drain_settings(source: &mut dyn TelemetrySource) -> Vec<TelemetryRecord> {
    let mut records = Vec::new();
    let mut cursor = None;
    loop {
        let CollectionRead::Page { records: page, next_cursor } =
            source.read_page(TelemetryStream::SettingObservations, cursor.as_deref()).await.unwrap()
        else {
            panic!("settings page")
        };
        records.extend(page);
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    records
}

#[tokio::test]
async fn bound_settings_preserve_default_sources_and_query_store_option_layouts_across_export_roundtrip() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: settings_budget(&CollectionBudget::default()),
    };

    for (waits, policy, available) in [(false, false, 15), (true, false, 17), (false, true, 19), (true, true, 21)] {
        let (provider, trace) =
            scripted::provider("fixture.invalid", 1433, Some(1), replies(scoped_rows(), waits, policy)).unwrap();
        let mut source = MssqlBinding(provider).telemetry_source(&request).unwrap();
        let description = source.describe().await.unwrap();
        assert!(description.matches_request(&request).is_ok());
        assert!(description.target.database().unwrap().incarnation.is_none());
        let records = drain_settings(source.as_mut()).await;
        let mut settings = Vec::new();
        for (index, record) in records.into_iter().enumerate() {
            let exported = export_roundtrip(
                &description,
                &format!("query-store-settings-options-{waits}-{policy}-{index}"),
                record,
            );
            let TelemetryRecord::Setting(setting) = exported.record else { panic!("setting record") };
            assert!(!setting.name.starts_with("culprit_settings_"));
            settings.push(setting);
        }

        let scoped_default = settings
            .iter()
            .find(|s| s.namespace == "sys.database_scoped_configurations" && s.name == "MAXDOP")
            .unwrap();
        assert_eq!(scoped_default.value.as_deref(), Some("9007199254740993"));
        assert_eq!(scoped_default.native_is_default, Some(true));
        assert_eq!(scoped_default.default_source, SettingDefaultSource::NativeFlag);

        let scoped_non_default = settings
            .iter()
            .find(|s| s.namespace == "sys.database_scoped_configurations" && s.name == "LEGACY_CARDINALITY_ESTIMATION")
            .unwrap();
        assert_eq!(scoped_non_default.native_is_default, Some(false));
        assert_eq!(scoped_non_default.default_source, SettingDefaultSource::Unknown);

        let server = settings
            .iter()
            .find(|s| s.namespace == "sys.configurations" && s.name == "max degree of parallelism")
            .unwrap();
        assert_eq!(server.scope, MeasurementScope::Server);
        assert_eq!(server.value.as_deref(), Some("8"));
        assert_eq!(server.value_in_use.as_deref(), Some("0"));
        assert_eq!(server.default_value.as_deref(), Some("0"));
        assert_eq!(server.default_source, SettingDefaultSource::EngineSpec);

        let broker = settings.iter().find(|s| s.namespace == "sys.databases" && s.name == "is_broker_enabled").unwrap();
        assert_eq!(broker.value.as_deref(), Some("0"));
        assert_eq!(broker.default_value, None);
        assert_eq!(broker.default_source, SettingDefaultSource::Unknown);

        let qs = settings.iter().filter(|s| s.namespace == "sys.database_query_store_options").collect::<Vec<_>>();
        assert_eq!(qs.len(), 21);
        assert_eq!(qs.iter().filter(|s| s.value.is_some()).count(), available);
        assert_eq!(qs.iter().find(|s| s.name == "wait_stats_capture_mode").unwrap().value.is_none(), !waits);
        assert_eq!(qs.iter().find(|s| s.name == "capture_policy_execution_count").unwrap().value.is_none(), !policy);
        assert_eq!(qs.iter().find(|s| s.name == "actual_state_desc").unwrap().nature, SettingNature::State);
        assert_eq!(qs.iter().find(|s| s.name == "current_storage_size_mb").unwrap().nature, SettingNature::Measurement);

        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }

    // Older SQL Server layouts without is_value_default preserve native_is_default = None and Unknown default source.
    let (provider, trace) =
        scripted::provider("fixture.invalid", 1433, Some(1), replies(old_layout_scoped_rows(), true, true)).unwrap();
    let mut source = MssqlBinding(provider).telemetry_source(&request).unwrap();
    let description = source.describe().await.unwrap();
    let records = drain_settings(source.as_mut()).await;
    let scoped = records
        .into_iter()
        .enumerate()
        .find_map(|(index, record)| {
            let exported = export_roundtrip(&description, &format!("old-scoped-{index}"), record);
            match exported.record {
                TelemetryRecord::Setting(setting)
                    if setting.namespace == "sys.database_scoped_configurations" && setting.name == "MAXDOP" =>
                {
                    Some(setting)
                }
                _ => None,
            }
        })
        .unwrap();
    assert_eq!(scoped.value, None);
    assert_eq!(scoped.native_is_default, None);
    assert_eq!(scoped.default_value, None);
    assert_eq!(scoped.default_source, SettingDefaultSource::Unknown);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}
