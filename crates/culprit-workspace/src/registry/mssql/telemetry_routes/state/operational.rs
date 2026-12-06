use super::super::*;
use super::fixtures::*;
use culprit_core::telemetry::CounterUnit;

fn operational_request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget { page_rows: 2, ..Default::default() },
    }
}

fn local_file_rows() -> Vec<NativeRow> {
    let group = replace(&space_row(), &[("database_name", Val::Text("shop".into()))]);
    let data = replace(&file_row(), &[("database_name", Val::Text("shop".into())), ("database_id", Val::Int(7))]);
    let log = replace(
        &data,
        &[
            ("native_id", Val::Int(2)),
            ("name", Val::Text("shop-log".into())),
            ("file_type", Val::Int(1)),
            ("file_type_desc", Val::Text("LOG".into())),
            ("data_space_id", Val::Int(0)),
            ("filegroup_read_only", Val::Null),
            ("size_pages", Val::Int(32)),
            ("used_pages", Val::Null),
        ],
    );
    vec![group, data, log]
}

fn local_file_replies(ed: i64, writable: bool) -> Replies {
    let unsupported =
        || Err(ScriptError::Source(Error::new(ErrorCode::Unsupported, "controlled independent family unavailable")));
    let platform = replace(&instance_metadata(), &[("edition", Val::Int(ed))]);
    let pressure = || replace(&instance_pressure(), &[("observed_at", Val::Text("2020-01-01T06:02:00Z".into()))]);
    vec![
        Ok(vec![NativeRow::of(&[("edition", Val::Int(ed)), ("configured_log_rate_capability", Val::Int(0))])]),
        Ok(vec![platform.clone()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![local_authority(ed, "2020-01-01T06:00:00Z", writable)]),
        Ok(vec![clock(true, "2020-01-01T06:02:00Z")]),
        Ok(vec![pressure()]),
        unsupported(),
        Ok(vec![pressure()]),
        Ok(local_file_rows()),
        Ok(vec![pressure()]),
        unsupported(),
        Ok(vec![pressure()]),
        unsupported(),
        Ok(vec![pressure()]),
        unsupported(),
        Ok(vec![clock(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![platform]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![local_authority(ed, "2020-01-01T06:03:00Z", writable)]),
    ]
}

fn full_local_replies(ed: i64, writable: bool) -> Replies {
    let mut full = local_file_replies(ed, writable);
    full[6] = Ok(vec![replace(&space_row(), &[("database_name", Val::Text("shop".into()))])]);
    let io_data = replace(&storage_io_row(), &[("database_id", Val::Int(7)), ("engine_edition", Val::Int(ed))]);
    let io_log = replace(&io_data, &[("file_id", Val::Int(2)), ("native_type", Val::Text("1".into()))]);
    full[10] = Ok(vec![io_data, io_log]);
    full[12] = Ok(vec![NativeRow::of(&[
        ("native_rows", Val::Int(1)),
        ("known_rows", Val::Int(1)),
        ("reserved_space_kb", Val::Int(9_007_199_254_740_993)),
    ])]);
    full[14] = Ok(vec![pvs_layout(ed, if ed == 8 { 12 } else { 16 }, 1, 1)]);
    full.insert(15, Ok(vec![NativeRow::of(&[("adr", Val::Int(1))])]));
    full.insert(16, Ok(vec![pvs_row()]));
    full
}

fn operational_rows(rows: &[TelemetryRecord]) -> Vec<Observation> {
    rows.iter()
        .map(|row| {
            let TelemetryRecord::Operational(row) = row else { panic!("operational observation") };
            row.clone()
        })
        .collect()
}

#[tokio::test]
async fn local_operational_files_and_families_compose_storage_report_and_byte_limits() {
    for (ed, writable) in [(2, true), (3, true), (4, true), (8, true), (3, false), (8, false)] {
        let (mut source, _) = source(local_file_replies(ed, writable), &operational_request(), Some(1));
        let description = source.describe().await.unwrap();
        let context = description.snapshot_read_context().unwrap();
        assert!(context.has_qualified_local_owner());
        assert_eq!(context.database_writable, None, "ordinary Snapshot does not borrow acquisition role");
        let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(rows.len(), 3);
        for row in &rows {
            export_roundtrip(&description, &format!("local-file-{ed}-{writable}"), row.clone());
        }
        let storage = StorageRead::from_source(&description, operational_rows(&rows), true).unwrap();
        let report = culprit_core::analysis::storage::explain(&storage).unwrap();
        let summary = report.file_summary.as_ref().unwrap();
        assert_eq!(
            (summary.data_file_count, summary.log_file_count, summary.other_file_count),
            (Some(1), Some(1), Some(0))
        );
        assert_eq!(summary.data_allocated_bytes.as_deref(), Some("1048576"));
        assert_eq!(summary.data_used_bytes.as_deref(), Some("524288"));
        assert_eq!(summary.log_catalog_allocated_bytes.as_deref(), Some("262144"));
        assert_eq!(report.source_state, SourceState::Partial);
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    let mut denied = local_file_replies(3, true);
    denied[8] = Err(ScriptError::Source(Error::new(ErrorCode::PermissionDenied, "fixture file permission denied")));
    let (mut source, _) = source(denied, &operational_request(), Some(1));
    let description = source.describe().await.unwrap();
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let report = culprit_core::analysis::storage::explain(
        &StorageRead::from_source(&description, operational_rows(&rows), true).unwrap(),
    )
    .unwrap();
    assert_eq!(report.file_summary.unwrap().data_file_count, None);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut unknown = local_file_replies(3, true);
    let mut files = local_file_rows();
    files[1] = replace(&files[1], &[("used_pages", Val::Null), ("database_is_snapshot", Val::Null)]);
    unknown[8] = Ok(files);
    let (mut source, _) = super::super::source(unknown, &operational_request(), Some(1));
    let description = source.describe().await.unwrap();
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let summary = culprit_core::analysis::storage::explain(
        &StorageRead::from_source(&description, operational_rows(&rows), true).unwrap(),
    )
    .unwrap()
    .file_summary
    .unwrap();
    assert_eq!(summary.data_file_count, Some(1));
    assert_eq!(summary.data_allocated_bytes, None);
    assert_eq!(summary.data_used_bytes, None);
    assert_eq!(summary.log_catalog_allocated_bytes.as_deref(), Some("262144"));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut byte_limited = operational_request();
    byte_limited.budget.page_bytes = 1024;
    let (mut source, _) = super::super::source(local_file_replies(3, true), &byte_limited, Some(1));
    source.describe().await.unwrap();
    assert!(matches!(
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap(),
        CollectionRead::Stopped(CollectionStop::ByteLimit)
    ));
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut full_req = operational_request();
    full_req.budget.max_queries = 22;
    for (ed, writable) in [(2, true), (3, true), (4, true), (8, true), (3, false), (8, false)] {
        let (mut source, _) = super::super::source(full_local_replies(ed, writable), &full_req, Some(1));
        let description = source.describe().await.unwrap();
        let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(rows.len(), 8);
        for row in &rows {
            export_roundtrip(&description, &format!("local-operational-{ed}-{writable}"), row.clone());
        }
        let obs = operational_rows(&rows);
        for row in &obs {
            if let ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::FileIo(file),
            )) = &row.body
            {
                assert_eq!(file.scope, FileScope::Database);
                assert_eq!(file.reset, ResetMarker::Unknown);
            }
        }
        let report = culprit_core::analysis::storage::explain(
            &StorageRead::from_source(&description, obs.clone(), true).unwrap(),
        )
        .unwrap();
        assert_eq!(report.source_state, SourceState::Collected);
        let versions = obs.iter().find(|row| row.source == culprit_core::source_id::VERSION_STORE).unwrap();
        let ObservationBody::CounterSample(version) = &versions.body else { panic!() };
        assert_eq!(version.value.integer(), Some(9_007_199_254_740_993));
        assert_eq!(
            (version.scope, version.unit, &version.reset),
            (MeasurementScope::Database, CounterUnit::Kibibytes, &ResetMarker::Unknown)
        );
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    // Version store and PVS edge cases: permission, null, disabled, missing-layout, pvs-null, known empty zero.
    for case in ["permission", "null", "disabled", "missing-layout", "pvs-null"] {
        let mut data = full_local_replies(3, true);
        match case {
            "permission" => {
                data[12] = Err(ScriptError::Source(Error::new(ErrorCode::PermissionDenied, "version denied")))
            }
            "null" => {
                data[12] = Ok(vec![NativeRow::of(&[
                    ("native_rows", Val::Int(1)),
                    ("known_rows", Val::Int(1)),
                    ("reserved_space_kb", Val::Null),
                ])])
            }
            "disabled" => {
                data[15] = Ok(vec![NativeRow::of(&[("adr", Val::Int(0))])]);
                let _ = data.remove(16);
            }
            "missing-layout" => {
                data[14] = Ok(vec![pvs_layout(3, 16, 0, 1)]);
                data.drain(15..=16);
            }
            "pvs-null" => data[16] = Ok(vec![replace(&pvs_row(), &[("persistent_version_store_size_kb", Val::Null)])]),
            _ => unreachable!(),
        }
        let (mut source, _) = super::super::source(data, &full_req, Some(1));
        let description = source.describe().await.unwrap();
        let obs = operational_rows(&drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await);
        let coverage =
            |name: &str| description.observation.snapshot().unwrap().sources.iter().find(|s| s.source == name).unwrap();
        if matches!(case, "permission" | "null") {
            assert_eq!(coverage(culprit_core::source_id::VERSION_STORE).state, SourceState::Unavailable);
            assert!(obs.iter().all(|row| row.source != culprit_core::source_id::VERSION_STORE));
        }
        if case == "disabled" {
            assert_eq!(coverage(culprit_core::source_id::PERSISTENT_VERSION_STORE).state, SourceState::NotApplicable);
        }
        if case == "missing-layout" {
            assert_eq!(coverage(culprit_core::source_id::PERSISTENT_VERSION_STORE).state, SourceState::Unavailable);
            assert_eq!(
                coverage(culprit_core::source_id::PERSISTENT_VERSION_STORE).stopped,
                Some(CollectionStop::SourceUnavailable)
            );
        }
        if case == "pvs-null" {
            let row = obs.iter().find(|row| row.source == culprit_core::source_id::PERSISTENT_VERSION_STORE).unwrap();
            let ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlPersistentVersionStore(sample),
            )) = &row.body
            else {
                panic!()
            };
            assert_eq!(sample.off_row_kibibytes, None);
            assert!(culprit_mssql::operations::persistent_versions::off_row_signal(sample).is_none());
        }
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified, "{case}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    let mut empty_zero = full_local_replies(8, false);
    empty_zero[12] = Ok(vec![NativeRow::of(&[
        ("native_rows", Val::Int(0)),
        ("known_rows", Val::Int(0)),
        ("reserved_space_kb", Val::Null),
    ])]);
    let (mut source, _) = super::super::source(empty_zero, &full_req, Some(1));
    source.describe().await.unwrap();
    let obs = operational_rows(&drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await);
    let sample = obs.iter().find(|row| row.source == culprit_core::source_id::VERSION_STORE).unwrap();
    let ObservationBody::CounterSample(counter) = &sample.body else { panic!() };
    assert_eq!(counter.value.integer(), Some(0));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn shared_instance_operational_exports_all_thirteen_records_and_refuses_closed_pages() {
    let request = CollectionRequest {
        subject: instance_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget { page_rows: 2, ..Default::default() },
    };
    let replies = |final_meta: NativeRow| -> Replies {
        vec![
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![clock(false, "2020-01-01T06:02:00Z")]),
            Ok(vec![replace(&space_row(), &[("database_name", Val::Null)])]),
            Ok(vec![temp_log_layout_row()]),
            Ok(vec![temp_log_row()]),
            Ok(vec![memory_clerks_row()]),
            Ok(vec![tempdb_metadata_layout_row()]),
            Ok(vec![tempdb_metadata_row()]),
            Ok(vec![replace(&instance_pressure(), &[("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into()))])]),
            Ok(scheduler_columns()),
            Ok(vec![schedulers_row()]),
            Ok(vec![instance_performance_row("2020-01-01T06:02:00.5Z")]),
            Ok(vec![replace(&processor_row(), &[("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into()))])]),
            Ok(vec![compiler_gateway_row()]),
            Ok(vec![clock(false, "2020-01-01T06:02:01Z")]),
            Ok(vec![final_meta]),
            Ok(vec![instance_epoch(100)]),
        ]
    };

    let (mut source, _) = source(replies(instance_metadata()), &request, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.is_partition_qualified());
    assert_eq!(description.observation.snapshot().unwrap().records, 13);
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(rows.len(), 13);
    for record in rows {
        let exported = export_roundtrip(&description, "native-instance", record);
        assert!(exported.record_id.is_some());
        let TelemetryRecord::Operational(observation) = exported.record else { panic!() };
        match observation.body {
            ObservationBody::CounterSample(counter) => assert_eq!(counter.scope, MeasurementScope::Server),
            ObservationBody::CounterSet(set) => assert_eq!(set.scope, MeasurementScope::Server),
            ObservationBody::OperationalSpace(space) => assert_eq!(space.scope, FileScope::Server),
            ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlInstanceResources(point),
            )) => {
                assert!(point.has_complete_population());
                assert!(point.matches_context(&description.snapshot_read_context().unwrap()));
            }
            _ => panic!("shared native resource family"),
        }
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let (mut changed, _) = super::super::source(
        replies(replace(&instance_metadata(), &[("process_id", Val::Int(43))])),
        &request,
        Some(1),
    );
    changed.describe().await.unwrap();
    drain_stream(changed.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(changed.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(changed.close().await, SourceShutdown::Quiescent);

    let (mut unconfirmed, trace) = super::super::source(replies(instance_metadata()), &request, Some(1));
    trace.unconfirmed_shutdown();
    unconfirmed.describe().await.unwrap();
    assert_eq!(unconfirmed.close().await, SourceShutdown::Unconfirmed);
    assert!(unconfirmed.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
}

#[tokio::test]
async fn pool_operational_composes_pool_read_performance_and_resource_views() {
    let (subject, budget, driver) =
        culprit_mssql_provider::native_test_support::pool_operational_fixture(22, SourceShutdown::Quiescent).unwrap();
    let request = CollectionRequest {
        subject: subject.clone(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget,
    };
    let mut source = MssqlBinding(driver).telemetry_source(&request).unwrap();
    let original = source.describe().await.unwrap();
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 21);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let authority = mssql_pool_current_authority(&original).unwrap().unwrap();
    assert!(authority.native.as_ref().unwrap().before.observed().is_some());
    let CollectionSubject::Shared { resource } = subject else { panic!() };
    assert_eq!(original.target, CollectionTarget::Shared(resource));
    assert_eq!(original.partition, SourcePartition::Target);
    assert_eq!(original.continuity, SourceContinuity::Unverified);
    for row in &rows {
        export_roundtrip(&original, "pool-native-scripted", row.clone());
    }
    let observations = operational_rows(&rows);
    assert!(MssqlPoolOperationalRead { source: original.clone(), observations: observations.clone() }.is_valid());
    let native = original.observation.snapshot().unwrap();
    let perf =
        native.sources.iter().find(|source| source.source == culprit_core::source_id::PERFORMANCE_COUNTERS).unwrap();
    let perfs = observations.iter().filter(|row| row.source == perf.source).collect::<Vec<_>>();
    let owner = culprit_portable_roster::builtin_roster().require(&engine_ids::MSSQL).unwrap();
    let report = culprit_core::analysis::performance_counters::explain_source_in(
        &original,
        perf,
        &perfs,
        true,
        EngineAccess::admitted(owner),
    )
    .unwrap();
    assert_eq!(report.population, culprit_core::PerformanceCounterPopulation::SharedPool);
    let resources = culprit_core::analysis::instance_resources::explain_source(&original, &observations, true).unwrap();
    assert_eq!(resources.schedulers.unwrap().entries.len(), 1);
    assert!(resources.groups.is_empty());

    let tempdb = observations.iter().find(|row| row.source == culprit_core::source_id::TEMP_CAPACITY).unwrap();
    let ObservationBody::OperationalSpace(space) = &tempdb.body else { panic!() };
    assert_eq!(space.population, StoragePopulation::SharedTempdbDataFiles);
    assert_eq!(space.scope, FileScope::Server);
    assert_eq!(space.total_bytes.as_deref(), Some("1048576"));
    assert_eq!(space.used_bytes.as_deref(), Some("327680"));
    let read = StorageRead::from_source(&original, vec![tempdb.clone()], true).unwrap();
    assert!(read.is_valid());
    assert_eq!(read.target, original.target);
    assert_eq!(read.sources.len(), 1);

    let (subject, budget, driver) =
        culprit_mssql_provider::native_test_support::pool_operational_fixture(20, SourceShutdown::Quiescent).unwrap();
    let tight_req = CollectionRequest {
        subject,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget,
    };
    let mut tight = MssqlBinding(driver).telemetry_source(&tight_req).unwrap();
    tight.describe().await.unwrap();
    drain_stream(tight.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(CollectionStop::from_error(&tight.finish().await.unwrap_err()), CollectionStop::QueryLimit);
    assert!(tight.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
    assert_eq!(tight.close().await, SourceShutdown::Quiescent);

    let denied_replies = vec![
        Ok(vec![edition(5)]),
        Ok(vec![replace(&pool_current_member("2020-01-01T06:00:00Z"), &[("server_performance_state", Val::Int(0))])]),
        Ok(vec![replace(&pool_current_member("2020-01-01T06:00:02Z"), &[("server_performance_state", Val::Int(0))])]),
        Ok(vec![replace(&pool_current_member("2020-01-01T06:00:03Z"), &[("server_performance_state", Val::Int(0))])]),
    ];
    let denied_req = CollectionRequest {
        subject: pool_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget { max_queries: 22, ..Default::default() },
    };
    let (mut denied, _) = super::super::source(denied_replies, &denied_req, Some(1));
    let original = denied.describe().await.unwrap();
    assert_eq!(original.observation.snapshot().unwrap().coverage_state().unwrap(), SourceState::Unavailable);
    assert!(drain_stream(denied.as_mut(), TelemetryStream::OperationalSamples).await.is_empty());
    assert_eq!(denied.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(denied.close().await, SourceShutdown::Quiescent);
}
