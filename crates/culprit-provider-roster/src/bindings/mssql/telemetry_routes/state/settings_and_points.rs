use super::super::{query_plan::two_replica_groups, *};
use super::fixtures::*;
use crate::bindings::mssql::scripted::{answering_server, outside_a_pool};
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_model::error::{ErrorCode, SourceRefusal};
use culprit_model::{coverage::SourceState, error_detail::CollectionStop, time::ResetMarker};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::{
    catalog::settings::{MssqlSettingsFormat, bounded_budget as settings_budget},
    resources::reads::counters::wait_budget,
};
use culprit_protocol::settings::SettingNature;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};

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

pub(in super::super) fn boxed_settings_replies() -> Replies {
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

fn mi_settings_replies(major: u32) -> Replies {
    let mut rows = boxed_settings_replies();
    rows[0] = Ok(vec![edition(8)]);
    for index in [1, 14] {
        rows[index] = Ok(vec![replace(
            &instance_metadata(),
            &[("edition", Val::Int(8)), ("major", Val::Text(major.to_string()))],
        )]);
    }
    for (index, at) in [(3, "2020-01-01T06:00:00Z"), (16, "2020-01-01T06:02:02Z")] {
        rows[index] = Ok(vec![replace(
            &local_authority(8, at, true),
            &[
                ("major", Val::Int(i64::from(major))),
                ("server_version", Val::Text(format!("{major}.0.2000.8"))),
                ("incarnation", Val::Null),
                ("physical_incarnation", Val::Null),
                ("replica_id", Val::Null),
            ],
        )]);
    }
    let properties = replace(
        &database_properties_row("2020-01-01T06:02:00Z"),
        &[
            ("selected_database_id", Val::Int(7)),
            ("catalog_database_id", Val::Int(7)),
            ("local_role_catalog_id", Val::Int(7)),
            ("database_name", Val::Text("shop".into())),
            ("selected_database", Val::Text("shop".into())),
            ("native_engine_edition", Val::Int(8)),
        ],
    );
    rows[6] = Ok(vec![framed_settings_row(properties)]);
    rows[12] = Ok(vec![framed_settings_row(replace(&query_store_options_row(), &[("engine_edition", Val::Int(8))]))]);
    rows
}

pub(in super::super) fn azure_settings_replies() -> Replies {
    let mut rows =
        vec![Ok(vec![edition(5)]), Ok(vec![azure_identity()]), Ok(vec![clock(true, "2020-01-01T06:02:00Z")])];
    for row in [database_properties_row("2020-01-01T06:02:00Z"), scoped_setting_row(), query_store_options_row()] {
        rows.extend([Ok(vec![azure_pressure(false)]), Ok(vec![row])]);
    }
    rows.extend([Ok(vec![clock(true, "2020-01-01T06:02:01Z")]), Ok(vec![azure_identity()])]);
    rows
}

pub(in super::super) fn azure_wait_replies() -> Replies {
    vec![
        Ok(vec![edition(5)]),
        Ok(vec![azure_identity()]),
        Ok(vec![clock(false, "2020-01-01T06:02:00Z")]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![wait_row("WRITELOG", 9_007_199_254_740_993), wait_row("SLEEP_TASK", 10)]),
        Ok(vec![clock(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![azure_identity()]),
    ]
}

fn azure_operational_replies() -> Replies {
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
    vec![
        Ok(vec![NativeRow::of(&[("edition", Val::Int(5)), ("configured_log_rate_capability", Val::Int(1))])]),
        Ok(vec![configured_identity]),
        Ok(vec![answering_server(&azure_identity(), "2020-01-01T06:02:00Z")]),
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
        Ok(vec![queue_row()]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![version_store_row()]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![pvs_layout(5, 12, 1, 1)]),
        Ok(vec![NativeRow::of(&[("adr", Val::Int(0))])]),
        Ok(vec![outside_a_pool()]),
        Ok(vec![clock(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![answering_server(&azure_identity(), "2020-01-01T06:02:02Z")]),
    ]
}

fn plan_cache_replies() -> Replies {
    vec![
        Ok(vec![edition(5)]),
        Ok(vec![azure_identity()]),
        Ok(vec![clock(false, "2020-01-01T06:02:00Z")]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![cache_summary_row()]),
        Ok(vec![clock(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![azure_identity()]),
    ]
}

fn azure_missing_index_replies(metadata: bool, final_metadata: bool, links: bool) -> Replies {
    let mut replies =
        vec![Ok(vec![edition(5)]), Ok(vec![azure_identity()]), Ok(vec![clock(metadata, "2020-01-01T06:02:00Z")])];
    if metadata {
        replies.extend([Ok(vec![azure_pressure(false)]), Ok(vec![missing_index_row()])]);
        replies.push(if links { Ok(vec![]) } else { Err(scripted::refusal(ErrorCode::PermissionDenied, 300)) });
    }
    replies.extend([Ok(vec![clock(final_metadata, "2020-01-01T06:02:01Z")]), Ok(vec![azure_identity()])]);
    replies
}

fn boxed_missing_index_replies() -> Replies {
    let authority = |at: &str| {
        replace(
            &local_authority(3, at, true),
            &[("selected_database_id", Val::Int(5)), ("catalog_database_id", Val::Int(5))],
        )
    };
    vec![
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
    ]
}

#[tokio::test]
async fn boxed_mi_azure_and_profiled_settings_compose_export_and_safety_acquisition_headers() {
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

    // Managed Instance editions 12 and 16 preserve scope, SettingNature, and ExportedRecord round-trip.
    for major in [12, 16] {
        let (mut mi, _) = source(mi_settings_replies(major), &request, Some(1));
        let original = mi.describe().await.unwrap();
        assert!(original.matches_request(&request).is_ok());
        assert!(original.target.database().unwrap().incarnation.is_none());
        let records = drain_stream(mi.as_mut(), TelemetryStream::SettingObservations).await;
        for record in &records {
            export_roundtrip(&original, &format!("original-mi-settings-{major}"), record.clone());
        }
        let values = records
            .iter()
            .map(|record| match record {
                TelemetryRecord::Setting(value) => value,
                _ => panic!("original native Setting row"),
            })
            .collect::<Vec<_>>();
        let query_store = values.iter().find(|value| value.name == "actual_state_desc").unwrap();
        assert_eq!(query_store.value.as_deref(), Some("READ_ONLY"));
        assert_eq!(query_store.nature, SettingNature::State);
        assert_eq!(mi.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(mi.close().await, SourceShutdown::Quiescent);
    }

    // Missing values and defaults must not produce an application setting.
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
    assert!(culprit_mssql::catalog::settings::project_observation(value).is_none());
    assert_eq!(null_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(null_src.close().await, SourceShutdown::Quiescent);

    // Profiled Settings via builtin safety emits NativeSettingsContext, blocks retired pages, refuses SQL Server 2016.
    let admission = builtin_admission(&request, || true);
    let (mut profiled, _) = safety_source(boxed_settings_replies(), &request, &admission, Some(1));
    let description = profiled.describe().await.unwrap();
    assert!(description.partition_is_consistent());
    assert_eq!(
        description.observation.snapshot_settings_context(),
        Some(&NativeSettingsContext { format: MssqlSettingsFormat::Server.into(), version: "16".into() })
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

    let mut old = boxed_settings_replies();
    old[1] = Ok(vec![replace(&instance_metadata(), &[("major", Val::Text("13".into()))])]);
    old[3] = Ok(vec![replace(&local_authority(3, "2020-01-01T06:00:00Z", true), &[("major", Val::Int(13))])]);
    let (mut refused, _) = safety_source(old, &request, &admission, Some(1));
    let error = refused.describe().await.unwrap_err();
    let refusal = error.diagnostic().and_then(|diagnostic| diagnostic.refusal.as_ref());
    let Some(SourceRefusal::UnapprovedRelease { found, .. }) = refusal else { panic!("{error:?}") };
    assert_eq!(found, "SQL Server 2016");
    assert_eq!(refused.query_count(), 4);
    assert_eq!(refused.close().await, SourceShutdown::Quiescent);

    // Azure SQL Settings paginates 46 distinct ExportedRecord IDs across multiple pages and matches profiled WaitCounters.
    let paged_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: CollectionBudget { page_rows: 32, ..Default::default() },
    };
    let (mut azure, _) = source(azure_settings_replies(), &paged_req, Some(1));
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

    let (mut az_prof_settings, _) = safety_source(azure_settings_replies(), &request, &admission, Some(1));
    let az_desc = az_prof_settings.describe().await.unwrap();
    assert_eq!(az_desc.partition, SourcePartition::Target);
    assert_eq!(az_desc.target.database().unwrap().incarnation.as_deref(), Some("logical-guid"));
    assert!(!drain_stream(az_prof_settings.as_mut(), TelemetryStream::SettingObservations).await.is_empty());
    assert_eq!(az_prof_settings.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(az_prof_settings.close().await, SourceShutdown::Quiescent);

    let waits_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::WaitCounters,
        ))),
        budget: wait_budget(&CollectionBudget::default()),
    };
    let waits_admission = builtin_admission(&waits_req, || true);
    let (mut waits_src, _) = safety_source(azure_wait_replies(), &waits_req, &waits_admission, Some(1));
    let waits_desc = waits_src.describe().await.unwrap();
    assert_eq!(waits_desc.target, az_desc.target);
    assert_eq!(waits_desc.partition, SourcePartition::Target);
    let wait_records = drain_stream(waits_src.as_mut(), TelemetryStream::WaitCounterSamples).await;
    assert_eq!(wait_records.len(), 2);
    let mut wait_ids = std::collections::BTreeSet::new();
    for record in wait_records {
        let exported = export_roundtrip(&waits_desc, "wait-fixture", record);
        assert!(wait_ids.insert(exported.record_id.unwrap()));
        let TelemetryRecord::WaitCounter(counter) = exported.record else { panic!() };
        assert_eq!(counter.reset, ResetMarker::Unknown);
    }
    assert_eq!(waits_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(waits_src.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn azure_operational_missing_indexes_cache_summary_and_tuning_compose_exports() {
    let op_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget { page_rows: 2, ..Default::default() },
    };
    let (mut op_src, _) = source(azure_operational_replies(), &op_req, Some(1));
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
                crate::mssql::MssqlFact::ConfiguredLogRateLimits(point)
            )),
            ..
        }) if point.workload_group_bytes_per_second == Some(Counter::new(9_007_199_254_740_993))
    )));
    assert!(exported.iter().any(|row| matches!(
        &row.record,
        TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::mssql::MssqlFact::DatabaseProperties(point)
            )),
            ..
        }) if point.database == "sample" && point.catalog_state.code == Some(0) && point.catalog_read_only == Some(false)
    )));
    assert_eq!(op_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(op_src.close().await, SourceShutdown::Quiescent);

    // Azure MissingIndexes: all 4 (metadata, final_metadata, links) visibility combinations.
    let mi_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::MissingIndexes,
        ))),
        budget: CollectionBudget::default(),
    };
    for (metadata, final_metadata, links) in
        [(true, true, true), (true, true, false), (true, false, true), (false, false, true)]
    {
        let replies = azure_missing_index_replies(metadata, final_metadata, links);
        let (mut mi_src, _) = source(replies, &mi_req, Some(1));
        let description = mi_src.describe().await.unwrap();
        // Azure SQL Database doesn't say here whether the database is writable.
        assert!(matches!(description.observation, SourceObservation::Snapshot { header: None, .. }));
        let coverage = &description.observation.snapshot().unwrap().sources[0];
        let rows = drain_stream(mi_src.as_mut(), TelemetryStream::OperationalSamples).await;
        if metadata {
            assert_eq!(
                coverage.state,
                if final_metadata && links { SourceState::Collected } else { SourceState::Partial }
            );
            let TelemetryRecord::Operational(obs) = &rows[0] else { panic!() };
            let ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::mssql::MssqlFact::MssqlMissingIndex(index),
            )) = &obs.body
            else {
                panic!()
            };
            assert_eq!(index.query_hashes.is_some(), links);
            assert_eq!(obs.key, culprit_mssql::reads::ReadRow::key(index.as_ref()).unwrap());
            assert!(obs.is_valid());
        } else {
            assert_eq!(coverage.state, SourceState::Unavailable);
            assert!(rows.is_empty());
        }
        assert_eq!(mi_src.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(mi_src.close().await, SourceShutdown::Quiescent);
    }

    // Local MissingIndexes emits SnapshotCaptureHeader::LocalResource { database_writable: true }.
    let (mut mi_src, _) = source(boxed_missing_index_replies(), &mi_req, Some(1));
    let description = mi_src.describe().await.unwrap();
    assert!(matches!(
        description.observation,
        SourceObservation::Snapshot {
            header: Some(SnapshotCaptureHeader::LocalResource { database_writable: true, .. }),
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
    let cache_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::PlanCacheSummary,
        ))),
        budget: CollectionBudget { page_rows: 2, ..Default::default() },
    };
    let (mut cache_src, _) = source(plan_cache_replies(), &cache_req, Some(1));
    let description = cache_src.describe().await.unwrap();
    let rows = drain_stream(cache_src.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(rows.len(), 6);
    for row in rows {
        export_roundtrip(&description, "cache-fixture", row);
    }
    assert_eq!(cache_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(cache_src.close().await, SourceShutdown::Quiescent);

    // Tuning preserves successful siblings and exports TuningObservations; failed layout marks all 4 unavailable.
    let tuning_replies = vec![
        Ok(vec![edition(5)]),
        Ok(vec![azure_identity()]),
        Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![tuning_layout_row()]),
        Ok(two_replica_groups()),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![tuning_option_row()]),
        Ok(vec![azure_pressure(false)]),
        Err(scripted::refusal(ErrorCode::PermissionDenied, 300)),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![tuning_forced_row()]),
        Ok(vec![azure_pressure(false)]),
        Ok(vec![]),
        Ok(vec![clock(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![azure_identity()]),
    ];
    let tuning_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::Tuning,
        ))),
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

    let failed_layout = vec![
        Ok(vec![edition(5)]),
        Ok(vec![azure_identity()]),
        Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
        Ok(vec![azure_pressure(false)]),
        Err(scripted::refusal(ErrorCode::PermissionDenied, 300)),
        Ok(vec![clock(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![azure_identity()]),
    ];
    let (mut failed_src, _) = source(failed_layout, &tuning_req, Some(1));
    let description = failed_src.describe().await.unwrap();
    let snapshot = description.observation.snapshot().unwrap();
    assert_eq!(snapshot.records, 0);
    assert!(snapshot.sources.iter().all(|s| s.state == SourceState::Unavailable && !s.complete_scope));
    assert!(drain_stream(failed_src.as_mut(), TelemetryStream::TuningObservations).await.is_empty());
    assert_eq!(failed_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(failed_src.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn buffered_snapshot_lifecycle_never_reopens_closed_or_failed_work_or_repeats_verification() {
    let wait_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::WaitCounters,
        ))),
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
