use super::super::*;
use super::fixtures::*;
use culprit_model::Counter;
use culprit_model::native_counters::CounterUnit;
use culprit_model::{
    MeasurementScope,
    coverage::SourceState,
    error::ErrorCode,
    error_detail::CollectionStop,
    resources::FileScope,
    time::{ResetMarker, SourceContinuity},
};
use culprit_mssql::own_reports::{MssqlReport, MssqlReportKind};
use culprit_mssql::resources::{pool, space::StoragePopulation};
use culprit_protocol::{CollectionBudget, CollectionSubject, CollectionTarget, SourceShutdown, TelemetryStream};

fn operational_request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget { page_rows: 2, ..Default::default() },
    }
}

// Where the answers stand in the scripts below. The server's pressure is asked for before each of the others.
const PROPERTIES: usize = 4;
const LOG_READ: usize = 6;
const FILE_READ: usize = 8;
const SEQUENCES_READ: usize = 10;
const IO_READ: usize = 12;
const VERSION_READ: usize = 14;
const PVS_LAYOUT: usize = 16;
const PVS_ADR: usize = 17;
const PVS_READ: usize = 18;
/// All of them, with the four that name the server at the end, and the one that opens the connection.
const FULL_QUERIES: u32 = 24;

/// The properties of the database and its clock. With an `error` the server gave only the clock.
fn properties(ed: i64, writable: bool, error: i64) -> NativeRow {
    let (name, id) = (Val::Text("shop".into()), Val::Int(7));
    let updateability = if writable { "READ_WRITE" } else { "READ_ONLY" };
    let values = [
        ("property_error_number", Val::Int(error)),
        ("database_name", name.clone()),
        ("selected_database", name),
        ("selected_database_id", id.clone()),
        ("catalog_database_id", id.clone()),
        ("local_role_catalog_id", id),
        ("native_engine_edition", Val::Int(ed)),
        ("updateability", Val::Text(updateability.into())),
    ];
    replace(&database_properties_row("2020-01-01T06:02:00Z"), &values)
}

fn local_file_replies(ed: i64, writable: bool) -> Replies {
    let unsupported = || Err(scripted::refusal(ErrorCode::Unsupported, 40515));
    let platform = scripted::metadata_of(ed);
    let pressure = || replace(&instance_pressure(), &[("observed_at", Val::Text("2020-01-01T06:02:00Z".into()))]);
    vec![
        Ok(vec![NativeRow::of(&[("edition", Val::Int(ed)), ("configured_log_rate_capability", Val::Int(0))])]),
        Ok(vec![platform.clone()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![local_authority(ed, "2020-01-01T06:00:00Z", writable)]),
        Ok(vec![properties(ed, writable, 208)]),
        Ok(vec![pressure()]),
        unsupported(),
        Ok(vec![pressure()]),
        Ok(files("shop", 7)),
        Ok(vec![pressure()]),
        unsupported(),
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
    full[PROPERTIES] = Ok(vec![properties(ed, writable, 0)]);
    full[LOG_READ] = Ok(vec![replace(&space_row(), &[("database_name", Val::Text("shop".into()))])]);
    full[SEQUENCES_READ] = Ok(vec![sequence_row()]);
    let io_data = replace(&storage_io_row(), &[("database_id", Val::Int(7)), ("engine_edition", Val::Int(ed))]);
    let io_log = replace(&io_data, &[("file_id", Val::Int(2)), ("native_type", Val::Text("1".into()))]);
    full[IO_READ] = Ok(vec![io_data, io_log]);
    full[VERSION_READ] = Ok(vec![NativeRow::of(&[
        ("native_rows", Val::Int(1)),
        ("known_rows", Val::Int(1)),
        ("reserved_space_kb", Val::Int(9_007_199_254_740_993)),
    ])]);
    full[PVS_LAYOUT] = Ok(vec![pvs_layout(ed, if ed == 8 { 12 } else { 16 }, 1, 1)]);
    full.insert(PVS_ADR, Ok(vec![NativeRow::of(&[("adr", Val::Int(1))])]));
    full.insert(PVS_READ, Ok(vec![pvs_row()]));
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
        assert_eq!(context.database_writable, Some(writable), "the counters of one database say which role it had");
        let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(rows.len(), 3);
        for row in &rows {
            export_roundtrip(&description, &format!("local-file-{ed}-{writable}"), row.clone());
        }
        let storage = StorageRead::from_source(&description, &operational_rows(&rows), true).unwrap();
        let report = culprit_mssql::resources::space::report::explain(&storage).unwrap();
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
    denied[FILE_READ] = Err(scripted::refusal(ErrorCode::PermissionDenied, 300));
    let (mut source, _) = source(denied, &operational_request(), Some(1));
    let description = source.describe().await.unwrap();
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let report = culprit_mssql::resources::space::report::explain(
        &StorageRead::from_source(&description, &operational_rows(&rows), true).unwrap(),
    )
    .unwrap();
    assert_eq!(report.file_summary.unwrap().data_file_count, None);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut unknown = local_file_replies(3, true);
    let mut files = files("shop", 7);
    files[1] = replace(&files[1], &[("used_pages", Val::Null), ("database_is_snapshot", Val::Null)]);
    unknown[FILE_READ] = Ok(files);
    let (mut source, _) = super::super::source(unknown, &operational_request(), Some(1));
    let description = source.describe().await.unwrap();
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let summary = culprit_mssql::resources::space::report::explain(
        &StorageRead::from_source(&description, &operational_rows(&rows), true).unwrap(),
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

    // Raw SQL row byte budget stops during ReadSession acquisition; a larger page_bytes lets acquisition finish
    // and then stops FrozenSource::read_page when the serialized record plus STATE_RECORD_ENVELOPE_BYTES exceeds it.
    let mut read_limited = operational_request();
    read_limited.budget.page_bytes = 1024;
    let (mut source, _) = super::super::source(local_file_replies(3, true), &read_limited, Some(1));
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::ByteLimit);
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut page_limited = operational_request();
    page_limited.budget.page_bytes = 4096;
    let (mut source, _) = super::super::source(local_file_replies(3, true), &page_limited, Some(1));
    source.describe().await.unwrap();
    assert!(matches!(
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap(),
        CollectionRead::Stopped(CollectionStop::ByteLimit)
    ));
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut full_req = operational_request();
    full_req.budget.max_queries = FULL_QUERIES;
    for (ed, writable) in [(2, true), (3, true), (4, true), (8, true), (3, false), (8, false)] {
        let (mut source, _) = super::super::source(full_local_replies(ed, writable), &full_req, Some(1));
        let description = source.describe().await.unwrap();
        let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(rows.len(), 10);
        for row in &rows {
            export_roundtrip(&description, &format!("local-operational-{ed}-{writable}"), row.clone());
        }
        let obs = operational_rows(&rows);
        for row in &obs {
            if let ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(crate::mssql::MssqlFact::FileIo(
                file,
            ))) = &row.body
            {
                assert_eq!(file.scope, FileScope::Database);
                assert_eq!(file.reset, ResetMarker::Unknown);
            }
        }
        let report = culprit_mssql::resources::space::report::explain(
            &StorageRead::from_source(&description, &obs, true).unwrap(),
        )
        .unwrap();
        assert_eq!(report.source_state, SourceState::Collected);
        let versions =
            obs.iter().find(|row| row.source == culprit_mssql::read_sources::resources::VERSION_STORE.id).unwrap();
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
            "permission" => data[VERSION_READ] = Err(scripted::refusal(ErrorCode::PermissionDenied, 300)),
            "null" => {
                data[VERSION_READ] = Ok(vec![NativeRow::of(&[
                    ("native_rows", Val::Int(1)),
                    ("known_rows", Val::Int(1)),
                    ("reserved_space_kb", Val::Null),
                ])])
            }
            "disabled" => {
                data[PVS_ADR] = Ok(vec![NativeRow::of(&[("adr", Val::Int(0))])]);
                let _ = data.remove(PVS_READ);
            }
            "missing-layout" => {
                data[PVS_LAYOUT] = Ok(vec![pvs_layout(3, 16, 0, 1)]);
                data.drain(PVS_ADR..=PVS_READ);
            }
            "pvs-null" => {
                data[PVS_READ] = Ok(vec![replace(&pvs_row(), &[("persistent_version_store_size_kb", Val::Null)])])
            }
            _ => unreachable!(),
        }
        let (mut source, _) = super::super::source(data, &full_req, Some(1));
        let description = source.describe().await.unwrap();
        let obs = operational_rows(&drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await);
        let coverage =
            |name: &str| description.observation.snapshot().unwrap().sources.iter().find(|s| s.source == name).unwrap();
        if matches!(case, "permission" | "null") {
            assert_eq!(
                coverage(culprit_mssql::read_sources::resources::VERSION_STORE.id).state,
                SourceState::Unavailable
            );
            assert!(obs.iter().all(|row| row.source != culprit_mssql::read_sources::resources::VERSION_STORE.id));
        }
        if case == "disabled" {
            assert_eq!(
                coverage(culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id).state,
                SourceState::NotApplicable
            );
        }
        if case == "missing-layout" {
            assert_eq!(
                coverage(culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id).state,
                SourceState::Unavailable
            );
            assert_eq!(
                coverage(culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id).stopped,
                Some(CollectionStop::SourceUnavailable)
            );
        }
        if case == "pvs-null" {
            let row = obs
                .iter()
                .find(|row| row.source == culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id)
                .unwrap();
            let ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::mssql::MssqlFact::MssqlPersistentVersionStore(sample),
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
    empty_zero[VERSION_READ] = Ok(vec![NativeRow::of(&[
        ("native_rows", Val::Int(0)),
        ("known_rows", Val::Int(0)),
        ("reserved_space_kb", Val::Null),
    ])]);
    let (mut source, _) = super::super::source(empty_zero, &full_req, Some(1));
    source.describe().await.unwrap();
    let obs = operational_rows(&drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await);
    let sample = obs.iter().find(|row| row.source == culprit_mssql::read_sources::resources::VERSION_STORE.id).unwrap();
    let ObservationBody::CounterSample(counter) = &sample.body else { panic!() };
    assert_eq!(counter.value.integer(), Some(0));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

fn shared_operational_replies(final_meta: NativeRow) -> Replies {
    vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![clock(false, "2020-01-01T06:02:00Z")]),
        Ok(scheduler_columns()),
        Ok(vec![schedulers_row()]),
        Ok(vec![replace(&space_row(), &[("database_name", Val::Null)])]),
        Ok(vec![temp_log_layout_row()]),
        Ok(vec![temp_log_row()]),
        Ok(vec![tempdb_metadata_layout_row()]),
        Ok(vec![tempdb_metadata_row()]),
        Ok(vec![replace(&instance_pressure(), &[("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into()))])]),
        Ok(vec![replace(&processor_row(), &[("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into()))])]),
        Ok(vec![compiler_gateway_row()]),
        Ok(vec![instance_performance_row("2020-01-01T06:02:00.5Z")]),
        Ok(vec![memory_clerks_row()]),
        Ok(vec![clock(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![final_meta]),
        Ok(vec![instance_epoch(100)]),
    ]
}

#[tokio::test]
async fn shared_instance_operational_exports_all_thirteen_records_and_refuses_closed_pages() {
    let request = CollectionRequest {
        subject: instance_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget { page_rows: 2, ..Default::default() },
    };

    let (mut source, _) = source(shared_operational_replies(instance_metadata()), &request, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.is_partition_qualified());
    assert_eq!(description.observation.snapshot().unwrap().records, 13);
    assert!(description.server_started_at().is_some(), "nobody polls an instance by itself");
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(rows.len(), 13);
    for record in rows {
        let exported = export_roundtrip(&description, "native-instance", record);
        assert!(exported.record_id.is_some());
        let TelemetryRecord::Operational(observation) = exported.record else { panic!() };
        match observation.body {
            ObservationBody::CounterSample(counter) => assert_eq!(counter.scope, MeasurementScope::Server),
            ObservationBody::CounterSet(set) => assert_eq!(set.scope, MeasurementScope::Server),
            ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::mssql::MssqlFact::MssqlOperationalSpace(space),
            )) => assert_eq!(space.scope, FileScope::Server),
            ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::mssql::MssqlFact::MssqlInstanceResources(point),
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
        shared_operational_replies(replace(&instance_metadata(), &[("process_id", Val::Int(43))])),
        &request,
        Some(1),
    );
    changed.describe().await.unwrap();
    drain_stream(changed.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(changed.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(changed.close().await, SourceShutdown::Quiescent);

    let (mut unconfirmed, trace) =
        super::super::source(shared_operational_replies(instance_metadata()), &request, Some(1));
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
    let mut source = MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let original = source.describe().await.unwrap();
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 21);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let authority = pool::recorded_authority(&original).unwrap().unwrap();
    assert!(authority.native.as_ref().unwrap().before.observed().is_some());
    let CollectionSubject::Shared { resource } = subject else { panic!() };
    assert_eq!(original.target, CollectionTarget::Shared(resource));
    assert_eq!(original.partition, authority.partition());
    assert_eq!(original.continuity, SourceContinuity::Unverified);
    for row in &rows {
        export_roundtrip(&original, "pool-native-scripted", row.clone());
    }
    let observations = operational_rows(&rows);
    let native = original.observation.snapshot().unwrap();
    assert!(authority.operational_population(native).unwrap().accepts_read(&observations, true));
    let report = culprit_core::retained_synthesis::operational_reports::explain_rows(
        culprit_core::EngineReportKind::Mssql(MssqlReportKind::PerformanceCounters),
        &original,
        &observations,
        true,
    )
    .unwrap();
    let culprit_core::EngineReport::Mssql(MssqlReport::PerformanceCounters(reports)) = report else {
        panic!("the counters of this capture")
    };
    let [report] = reports.as_slice() else { panic!("one capture is one report") };
    assert_eq!(
        report.population,
        culprit_mssql_portable::reports::performance::PerformanceCounterPopulation::SharedPool
    );
    let report = culprit_core::retained_synthesis::operational_reports::explain_rows(
        culprit_core::EngineReportKind::Mssql(MssqlReportKind::InstanceResources),
        &original,
        &observations,
        true,
    )
    .unwrap();
    let culprit_core::EngineReport::Mssql(MssqlReport::InstanceResources(resources)) = report else {
        panic!("the pool's part of its instance")
    };
    assert_eq!(resources.schedulers.unwrap().entries.len(), 1);
    assert!(resources.groups.is_empty());

    let tempdb = observations.iter().find(|row| row.source == culprit_core::source_id::TEMP_CAPACITY).unwrap();
    let ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlOperationalSpace(space),
    )) = &tempdb.body
    else {
        panic!()
    };
    assert_eq!(space.population, StoragePopulation::SharedTempdbDataFiles);
    assert_eq!(space.scope, FileScope::Server);
    assert_eq!(space.total_bytes, Some(Counter::new(1_048_576)));
    assert_eq!(space.used_bytes, Some(Counter::new(327_680)));
    let read = StorageRead::from_source(&original, [tempdb], true).unwrap();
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
    let mut tight = MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&tight_req)).unwrap();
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

fn pool_operational_replies() -> Replies {
    const BEFORE: &str = "2020-01-01T06:00:00Z";
    const AT: &str = "2020-01-01T06:00:01Z";
    const UNTIL: &str = "2020-01-01T06:00:02Z";
    const FINAL: &str = "2020-01-01T06:00:03Z";
    let process = || {
        NativeRow::of(&[
            ("local_process_id", Val::Int(10)),
            ("local_started_ticks", Val::Int(100)),
            ("local_now_ticks", Val::Int(200)),
            ("local_started_without_offset", Val::Text("2019-12-31T23:00:00.000".into())),
            ("local_epoch_visible", Val::Bool(true)),
            ("replica_id", Val::Null),
        ])
    };
    let roster = || {
        vec![NativeRow::of(&[
            ("database_id", Val::Int(7)),
            ("database_name", Val::Text("fixture-db".into())),
            ("server_name", Val::Text("fixture-server".into())),
            ("logical_database_guid", Val::Text("11111111-1111-1111-1111-111111111111".into())),
            ("physical_database_guid", Val::Text("22222222-2222-2222-2222-222222222222".into())),
            ("primary_group_id", Val::Int(3)),
        ])]
    };
    let pressure = || pool_pressure(AT);
    let base_counter = extend(
        &instance_performance_row(AT),
        &[
            ("engine_edition", Val::Int(5)),
            ("database_edition", Val::Text("General Purpose".into())),
            ("edition", Val::Int(5)),
            ("process_id", Val::Int(10)),
            ("started_at_ticks", Val::Int(100)),
            ("ms_ticks", Val::Int(200)),
            ("updateability", Val::Text("READ_WRITE".into())),
        ],
    );
    let counters = vec![
        base_counter.clone(),
        replace(
            &base_counter,
            &[
                ("native_object", Val::Text("SQLServer:General Statistics".into())),
                ("native_name", Val::Text("User Connections".into())),
                ("native_type", Val::Int(65_792)),
            ],
        ),
        replace(
            &base_counter,
            &[
                ("native_object", Val::Text("SQLServer:Access Methods".into())),
                ("native_name", Val::Text("Page Splits/sec".into())),
                ("native_type", Val::Int(272_696_576)),
            ],
        ),
        replace(
            &base_counter,
            &[
                ("native_object", Val::Text("SQLServer:Workload Group Stats".into())),
                ("native_name", Val::Text("Queued requests".into())),
                ("native_instance", Val::Text("native-user-workload".into())),
                ("native_type", Val::Int(65_792)),
                ("rg_group_id", Val::Int(3)),
                ("rg_pool_id", Val::Int(2)),
                ("rg_name", Val::Text("native-user-workload".into())),
                ("rg_statistics_started_without_offset", Val::Text("2019-12-31T23:00:00.000".into())),
            ],
        ),
    ];
    let file = replace(
        &storage_io_row(),
        &[
            ("database_id", Val::Int(7)),
            ("database_name", Val::Text("fixture-db".into())),
            ("engine_edition", Val::Int(5)),
            ("database_edition", Val::Text("General Purpose".into())),
        ],
    );
    let tempdb = NativeRow::of(&[
        ("observed_at", Val::Text(AT.into())),
        ("database_name", Val::Null),
        ("total", Val::Int(1_048_576)),
        ("used", Val::Int(327_680)),
        ("users", Val::Int(131_072)),
        ("internals", Val::Int(65_536)),
        ("versions", Val::Int(65_536)),
    ]);
    vec![
        Ok(vec![edition(5)]),
        Ok(vec![pool_current_member(BEFORE)]),
        Ok(vec![process()]),
        Ok(roster()),
        Ok(vec![pressure()]),
        Ok(scheduler_columns()),
        Ok(vec![schedulers_row()]),
        Ok(vec![pressure()]),
        Ok(vec![tempdb]),
        Ok(vec![pressure()]),
        Ok(counters),
        Ok(vec![pressure()]),
        Ok(vec![file]),
        Ok(vec![pressure()]),
        Ok(vec![memory_clerks_row()]),
        Ok(vec![pool_current_member(UNTIL)]),
        Ok(vec![process()]),
        Ok(roster()),
        Ok(vec![pool_current_member(FINAL)]),
        Ok(vec![process()]),
        Ok(roster()),
    ]
}

#[tokio::test]
async fn pool_operational_rejects_foreign_rows_and_preserves_readonly_anchor_role() {
    let request = CollectionRequest {
        subject: pool_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget { max_queries: 22, ..Default::default() },
    };

    // Foreign file database_id and foreign counter process_id cannot publish through the pool binding.
    let mut foreign_file = pool_operational_replies();
    foreign_file[12] = Ok(vec![replace(&foreign_file[12].as_ref().unwrap()[0], &[("database_id", Val::Int(999))])]);
    let (mut src, _) = source(foreign_file, &request, Some(1));
    assert!(src.describe().await.is_err());
    assert!(src.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
    assert_eq!(src.close().await, SourceShutdown::Quiescent);

    let mut foreign_counter = pool_operational_replies();
    foreign_counter[10].as_mut().unwrap()[0] =
        replace(&foreign_counter[10].as_ref().unwrap()[0], &[("process_id", Val::Int(999))]);
    let (mut src, _) = source(foreign_counter, &request, Some(1));
    assert!(src.describe().await.is_err());
    assert!(src.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
    assert_eq!(src.close().await, SourceShutdown::Quiescent);

    // Mislabelled tempdb database_name or out-of-window tempdb timestamp cannot publish through the pool binding.
    for change in
        [("database_name", Val::Text("fixture-db".into())), ("observed_at", Val::Text("2020-01-01T05:59:59Z".into()))]
    {
        let mut bad_tempdb = pool_operational_replies();
        bad_tempdb[8] = Ok(vec![replace(&bad_tempdb[8].as_ref().unwrap()[0], &[change])]);
        let (mut src, _) = source(bad_tempdb, &request, Some(1));
        assert!(src.describe().await.is_err());
        assert!(src.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
        assert_eq!(src.close().await, SourceShutdown::Quiescent);
    }

    // Known read-only operational anchor preserves database_writable = Some(false); unknown role refuses.
    let mut readonly = pool_operational_replies();
    for index in [1, 15, 18] {
        readonly[index].as_mut().unwrap()[0] =
            replace(&readonly[index].as_ref().unwrap()[0], &[("updateability", Val::Text("READ_ONLY".into()))]);
    }
    for index in [10, 12] {
        for row in readonly[index].as_mut().unwrap() {
            *row = extend(row, &[("updateability", Val::Text("READ_ONLY".into()))]);
        }
    }
    let (mut src, _) = source(readonly, &request, Some(1));
    let original = src.describe().await.unwrap();
    assert_eq!(original.snapshot_read_context().unwrap().database_writable, Some(false));
    drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);

    let mut unknown_role = pool_operational_replies();
    unknown_role[1].as_mut().unwrap()[0] =
        replace(&unknown_role[1].as_ref().unwrap()[0], &[("updateability", Val::Null)]);
    let (mut src, _) = source(unknown_role, &request, Some(1));
    assert!(src.describe().await.is_err());
    assert_eq!(src.query_count(), 2);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);
}
