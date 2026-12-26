//! Exercise native failure, operational, processor-topology, and wait-counter captures through `MssqlBinding`.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use super::{
    query_store::{azure_pressure_row, clock_row, database_properties_row, drain_stream},
    *,
};
use culprit_core::telemetry::WaitCounterBinding;
use culprit_core::{
    ObservationBody,
    facts::{EngineFact, MssqlFact},
};
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
};
use culprit_model::{
    Counter, FileKind,
    measurement::CounterUnit,
    native_counters::{CounterNature, MeasurementValue},
    resources::{FileScope, FileSize, FileSizeLimit, IoAccounting},
    waits::WaitMechanism,
};
use culprit_model::{MeasurementScope, coverage::SourceState, time::ResetMarker};
use culprit_mssql::{
    native_failures::extended_events::MssqlExtendedEventKind,
    operations::queues::QueueKind,
    resources::{pool, processor::MssqlProcessCpuPoint, schedulers::MSSQL_SCHEDULER_FIELDS},
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream, wait_semantics::WaitCounterObservation,
};

fn azure_identity_row() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("sample".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}

fn space_row() -> NativeRow {
    NativeRow::of(&[
        ("row_kind", Val::Int(0)),
        ("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into())),
        ("database_name", Val::Text("sample".into())),
        ("native_id", Val::Int(1)),
        ("name", Val::Text("PRIMARY".into())),
        ("total", Val::Int(1000)),
        ("used", Val::Int(100)),
        ("max_bytes", Val::Null),
        ("can_grow", Val::Int(1)),
        ("reuse_wait", Val::Text("NOTHING".into())),
        ("users", Val::Int(50)),
        ("internals", Val::Null),
        ("versions", Val::Int(50)),
    ])
}

fn file_row() -> NativeRow {
    NativeRow::of(&[
        ("row_kind", Val::Int(1)),
        ("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into())),
        ("database_name", Val::Text("sample".into())),
        ("database_id", Val::Int(5)),
        ("native_id", Val::Int(1)),
        ("file_guid", Val::Null),
        ("file_type", Val::Int(0)),
        ("file_type_desc", Val::Text("ROWS".into())),
        ("file_state", Val::Int(0)),
        ("file_state_desc", Val::Text("ONLINE".into())),
        ("data_space_id", Val::Int(1)),
        ("name", Val::Text("sample-data".into())),
        ("size_pages", Val::Int(128)),
        ("max_size_pages", Val::Int(-1)),
        ("growth", Val::Int(64)),
        ("is_percent_growth", Val::Bool(false)),
        ("is_read_only", Val::Bool(false)),
        ("filegroup_read_only", Val::Bool(false)),
        ("is_sparse", Val::Bool(false)),
        ("database_is_snapshot", Val::Bool(false)),
        ("used_pages", Val::Int(64)),
    ])
}

fn base_storage_io_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(2)),
        ("file_id", Val::Int(1)),
        ("database_name", Val::Text("shop".into())),
        ("file_name", Val::Text("shop_data".into())),
        ("native_type", Val::Text("0".into())),
        ("shared", Val::Int(0)),
        ("temporary", Val::Int(0)),
        ("cache", Val::Int(0)),
        ("engine_edition", Val::Int(3)),
        ("database_edition", Val::Null),
        ("replica_id", Val::Null),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("reads", Val::Int(10)),
        ("read_ms", Val::Int(40)),
        ("queued_read_ms", Val::Int(9_007_199_254_740_993)),
        ("read_bytes", Val::Int(9_007_199_254_740_993)),
        ("writes", Val::Int(20)),
        ("write_ms", Val::Int(1800)),
        ("queued_write_ms", Val::Int(0)),
        ("write_bytes", Val::Int(16384)),
        ("size_on_disk_bytes", Val::Int(8192)),
        ("logical_pages", Val::Int(16)),
        ("maximum_pages", Val::Int(-1)),
        ("sample_ms", Val::Int(60000)),
    ])
}

fn operational_database_replies(storage_io_rows: Vec<NativeRow>, queue_counts: [i64; 3]) -> Replies {
    let props = replace(
        &database_properties_row("2020-01-01T06:02:00Z"),
        &[
            ("selected_database_id", Val::Int(5)),
            ("catalog_database_id", Val::Int(5)),
            ("local_role_catalog_id", Val::Int(5)),
            ("database_name", Val::Text("sample".into())),
            ("selected_database", Val::Text("sample".into())),
        ],
    );
    let sequence_row = NativeRow::of(&[
        ("native_id", Val::Text("identity:123:1".into())),
        ("name", Val::Text("dbo.items.id".into())),
        ("table_name", Val::Text("dbo.items".into())),
        ("current_value", Val::Text("9007199254740993".into())),
        ("step", Val::Text("1".into())),
        ("min_value", Val::Text("1".into())),
        ("max_value", Val::Text(i64::MAX.to_string())),
        ("cycles", Val::Int(0)),
    ]);
    let queue_row = |count: i64| {
        NativeRow::of(&[
            ("confirmed_count", Val::Int(count)),
            ("unattributed_count", Val::Int(0)),
            ("longest_wait_ms", Val::Null),
            ("unattributed_longest_wait_ms", Val::Null),
        ])
    };
    let version_store_row = NativeRow::of(&[
        ("native_rows", Val::Int(1)),
        ("known_rows", Val::Int(1)),
        ("reserved_space_kb", Val::Int(9_007_199_254_740_993)),
    ]);
    let pvs_layout = NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("major", Val::Int(12)),
        ("native_view", Val::Int(1)),
        ("adr_column", Val::Int(1)),
    ]);
    let pvs_row = NativeRow::of(&[
        ("pvs_filegroup_id", Val::Int(1)),
        ("persistent_version_store_size_kb", Val::Int(9_007_199_254_740_993)),
        ("online_index_version_store_size_kb", Val::Null),
        ("current_aborted_transaction_count", Val::Int(0)),
        ("oldest_active_transaction_id", Val::Int(9_007_199_254_740_993)),
        ("min_transaction_timestamp", Val::Int(-1)),
        ("offrow_version_cleaner_start_time", Val::Text("2020-01-01T07:58:30.1533333".into())),
        ("offrow_version_cleaner_end_time", Val::Null),
    ]);
    vec![
        Ok(vec![NativeRow::of(&[("edition", Val::Int(5)), ("configured_log_rate_capability", Val::Int(0))])]),
        Ok(vec![azure_identity_row()]),
        Ok(vec![props]),
        // LogCapacity, FileCapacity, Sequences (Temp and SuspectPages are skipped on Azure Database)
        Ok(vec![azure_pressure_row()]),
        Ok(vec![space_row()]),
        Ok(vec![azure_pressure_row()]),
        Ok(vec![space_row(), file_row()]),
        Ok(vec![azure_pressure_row()]),
        Ok(vec![sequence_row]),
        // FileIo
        Ok(vec![azure_pressure_row()]),
        Ok(storage_io_rows),
        // Queues: MemoryGrants, WorkerTasks, CompilationRequests
        Ok(vec![azure_pressure_row()]),
        Ok(vec![queue_row(queue_counts[0])]),
        Ok(vec![azure_pressure_row()]),
        Ok(vec![queue_row(queue_counts[1])]),
        Ok(vec![azure_pressure_row()]),
        Ok(vec![queue_row(queue_counts[2])]),
        // Tempdb version store
        Ok(vec![azure_pressure_row()]),
        Ok(vec![version_store_row]),
        // Cleanup transaction horizon (empty)
        Ok(vec![azure_pressure_row()]),
        Ok(vec![]),
        // Persistent version store (ADR enabled)
        Ok(vec![azure_pressure_row()]),
        Ok(vec![pvs_layout]),
        Ok(vec![NativeRow::of(&[("adr", Val::Int(1))])]),
        Ok(vec![pvs_row]),
        // Closing clock and final identity recheck
        Ok(vec![clock_row(true, "2020-01-01T06:02:01Z")]),
        Ok(vec![azure_identity_row()]),
    ]
}

fn instance_operational_replies(processor_row: NativeRow) -> Replies {
    let temp_space = replace(&space_row(), &[("database_name", Val::Null)]);
    let temp_log_layout = NativeRow::of(&[
        ("edition", Val::Int(3)),
        ("major", Val::Int(16)),
        ("database_id", Val::Int(2)),
        ("metadata_visible", Val::Int(1)),
        ("log_permission", Val::Int(1)),
        ("usage_columns", Val::Int(3)),
        ("file_columns", Val::Int(4)),
        ("reuse_columns", Val::Int(1)),
    ]);
    let temp_log_base = replace(
        &space_row(),
        &[
            ("database_name", Val::Null),
            ("name", Val::Text("tempdb".into())),
            ("total", Val::Int(9_007_199_254_740_993)),
            ("used", Val::Int(0)),
            ("reuse_wait", Val::Text("ACTIVE_TRANSACTION".into())),
        ],
    );
    let mut temp_log_cols: Vec<(&str, Val)> =
        temp_log_base.columns().map(|(name, value)| (name, value.clone())).collect();
    temp_log_cols.push(("database_id", Val::Int(2)));
    let temp_log = NativeRow::of(&temp_log_cols);

    let memory_clerk = NativeRow::of(&[
        ("type", Val::Text("CACHESTORE_SQLCP".into())),
        ("name", Val::Text("SQL Plans".into())),
        ("memory_node_id", Val::Int(0)),
        ("clerk_count", Val::Text("2".into())),
        ("pages_kb", Val::Text("9007199254740993".into())),
        ("virtual_memory_reserved_kb", Val::Text("1024".into())),
        ("virtual_memory_committed_kb", Val::Text("512".into())),
        ("awe_allocated_kb", Val::Text("0".into())),
        ("shared_memory_reserved_kb", Val::Null),
        ("shared_memory_committed_kb", Val::Text("0".into())),
        ("minimum_page_size_in_bytes", Val::Text("8192".into())),
        ("maximum_page_size_in_bytes", Val::Text("65536".into())),
    ]);
    let tempdb_meta_layout = NativeRow::of(&[
        ("metadata_enabled", Val::Int(1)),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("database_id", Val::Int(2)),
        ("database_created", Val::Text("2020-01-01T08:00:00.003".into())),
        ("permission", Val::Int(1)),
        ("metadata_visible", Val::Int(1)),
        ("columns_present", Val::Int(6)),
    ]);
    let tempdb_meta_row = NativeRow::of(&[
        ("metadata_enabled", Val::Int(1)),
        ("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into())),
        ("database_id", Val::Int(2)),
        ("database_created", Val::Text("2020-01-01T08:00:00.003".into())),
        ("memory_consumer_id", Val::Int(42)),
        ("memory_consumer_type", Val::Int(2)),
        ("memory_consumer_type_desc", Val::Text("VARHEAP".into())),
        ("memory_consumer_desc", Val::Text("Transaction".into())),
        ("allocated_bytes", Val::Int(8192)),
        ("used_bytes", Val::Int(4096)),
    ]);
    let scheduler_cols =
        MSSQL_SCHEDULER_FIELDS.iter().map(|field| NativeRow::of(&[("name", Val::Text(field.name.into()))])).collect();
    let scheduler_row = NativeRow::of(&[
        ("scheduler_id", Val::Int(0)),
        ("parent_node_id", Val::Int(3)),
        ("cpu_id", Val::Int(6)),
        ("status", Val::Text("VISIBLE ONLINE".into())),
        ("is_online", Val::Bool(true)),
        ("is_idle", Val::Bool(false)),
        ("failed_to_create_worker", Val::Null),
        ("current_tasks_count", Val::Int(8)),
        ("runnable_tasks_count", Val::Int(3)),
        ("current_workers_count", Val::Int(12)),
        ("active_workers_count", Val::Int(6)),
        ("work_queue_count", Val::Int(9_007_199_254_740_993)),
        ("pending_disk_io_count", Val::Int(0)),
        ("preemptive_switches_count", Val::Int(72)),
        ("context_switches_count", Val::Int(140)),
        ("idle_switches_count", Val::Int(12)),
        ("load_factor", Val::Int(9)),
        ("yield_count", Val::Int(160)),
        ("last_timer_activity", Val::Int(402101)),
        ("total_cpu_usage_ms", Val::Int(512)),
        ("total_scheduler_delay_ms", Val::Int(2)),
        ("ideal_workers_limit", Val::Int(14)),
        ("queued_disk_io_count", Val::Int(1)),
        ("total_enqueued_tasks", Val::Int(11)),
        ("total_signal_time", Val::Int(6)),
        ("total_waits_completed", Val::Int(3)),
        ("total_completed_tasks", Val::Int(3)),
        ("spinlock_wait_time_ms", Val::Int(0)),
        ("spinlock_max_wait_time_ms", Val::Int(0)),
        ("spinlock_wait_count", Val::Int(0)),
    ]);
    let mut perf_values: std::collections::BTreeMap<String, Val> = [
        ("counter_observed_at", Val::Text("2020-01-01T06:02:00.5Z".into())),
        ("engine_edition", Val::Int(3)),
        ("database_edition", Val::Null),
        ("replica_id", Val::Null),
        ("native_object", Val::Text("SQLServer:SQL Statistics".into())),
        ("native_name", Val::Text("Batch Requests/sec".into())),
        ("native_instance", Val::Text("".into())),
        ("native_type", Val::Int(272_696_576)),
        ("value", Val::Int(9_007_199_254_740_993)),
        ("rg_group_id", Val::Null),
        ("rg_pool_id", Val::Null),
        ("rg_name", Val::Null),
        ("rg_statistics_started_without_offset", Val::Null),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    for row in [instance_metadata(), instance_epoch(100)] {
        perf_values.extend(row.columns().map(|(k, v)| (k.to_owned(), v.clone())));
    }
    perf_values.insert("observed_at".into(), Val::Text("2020-01-01T06:02:00.5Z".into()));
    let perf_row = NativeRow::of(&perf_values.iter().map(|(k, v)| (k.as_str(), v.clone())).collect::<Vec<_>>());
    let gateway_row = NativeRow::of(&[
        ("pool_id", Val::Int(2)),
        ("name", Val::Text("Big Gateway".into())),
        ("max_count", Val::Int(1)),
        ("active_count", Val::Int(1)),
        ("waiter_count", Val::Int(2)),
        ("threshold_factor", Val::Int(8)),
        ("threshold", Val::Int(9_007_199_254_740_993)),
        ("is_active", Val::Bool(true)),
    ]);
    vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![clock_row(false, "2020-01-01T06:02:00Z")]),
        Ok(vec![temp_space]),
        Ok(vec![temp_log_layout]),
        Ok(vec![temp_log]),
        Ok(vec![memory_clerk]),
        Ok(vec![tempdb_meta_layout]),
        Ok(vec![tempdb_meta_row]),
        Ok(vec![replace(&instance_pressure(), &[("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into()))])]),
        Ok(scheduler_cols),
        Ok(vec![scheduler_row]),
        Ok(vec![perf_row]),
        Ok(vec![processor_row]),
        Ok(vec![gateway_row]),
        Ok(vec![clock_row(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
    ]
}

fn instance_subject() -> CollectionSubject {
    CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
            native: NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance"),
        },
    }
}

#[tokio::test]
async fn native_failures_database_ring_buffer_exports_through_binding() {
    let roster = culprit_portable_roster::builtin_roster();
    let azure_gov = NativeRow::of(&[
        ("database_name", Val::Text("azure-db".into())),
        ("incarnation", Val::Text("00000000-0000-0000-0000-000000000001".into())),
        ("physical_incarnation", Val::Text("00000000-0000-0000-0000-000000000002".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ]);
    let db_config = NativeRow::of(&[
        ("observed_at", Val::Text("2026-10-11T12:00:01Z".into())),
        ("event_session_id", Val::Int(65537)),
        ("generation", Val::Text("2026-10-11T11:55:00.0000000".into())),
        ("memory_kib", Val::Int(1024)),
        ("maximum_events", Val::Int(256)),
        ("has_error_reported", Val::Int(1)),
        ("has_attention", Val::Int(1)),
        ("has_deadlock_report", Val::Int(1)),
        ("has_event_predicate", Val::Int(0)),
    ]);
    let event_xml = "<event name=\"error_reported\" package=\"sqlserver\" timestamp=\"2026-10-11T12:00:01.1000000Z\"><data name=\"error_number\"><value>1222</value></data><data name=\"severity\"><value>16</value></data><data name=\"state\"><value>1</value></data><data name=\"is_intercepted\"><value>false</value></data><data name=\"message\"><value>private error text</value></data></event>";
    let ring_xml =
        format!("<RingBufferTarget truncated=\"0\" eventCount=\"1\" droppedCount=\"0\">{event_xml}</RingBufferTarget>");
    let db_target = NativeRow::of(&[
        ("observed_until", Val::Text("2026-10-11T12:00:02Z".into())),
        ("target_bytes", Val::Int((ring_xml.len() * 2) as i64)),
        ("target_xml", Val::Text(ring_xml)),
    ]);
    let replies = vec![
        Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])]),
        Ok(vec![azure_gov.clone()]),
        Ok(vec![db_config.clone()]),
        Ok(vec![db_target]),
        Ok(vec![azure_gov]),
        Ok(vec![db_config]),
    ];
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::NativeFailures),
        budget: CollectionBudget::default(),
    };
    let (mut source, _) = source(replies, &request, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.partition_is_consistent());
    let records = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(records.len(), 1);
    let owner = roster.require(&description.target.engine()).unwrap();
    let capture = CaptureIdentity {
        observation_id: "db-events-scripted".into(),
        revision: Some(CaptureRevision { outbox_id: "outbox-1".into(), owner_epoch: "1".into(), sequence: "1".into() }),
    };
    let exported = ExportedRecord::new_in(&description, &capture, records[0].clone(), owner).unwrap();
    let serialized = serde_json::to_string(&exported).unwrap();
    assert!(!serialized.contains("private error text"));
    assert_eq!(serde_json::from_str::<ExportedRecord>(&serialized).unwrap(), exported);
    let TelemetryRecord::Operational(observation) = &exported.record else { panic!("operational observation") };
    assert!(matches!(
        &observation.body,
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlExtendedEvent(event)))
            if matches!(event.kind, MssqlExtendedEventKind::ErrorReported { number: 1222, severity: 16, state: 1, intercepted: Some(false), .. })
    ));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn operational_database_capture_binds_storage_io_queues_sequences_and_versions_through_binding() {
    let roster = culprit_portable_roster::builtin_roster();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget::default(),
    };

    // Pass 1: conventional file I/O (sentinels, tempdb, zero-I/O) plus storage spaces, sequences, queues, version stores.
    let base = base_storage_io_row();
    let conventional_files = vec![
        base.clone(),
        replace(&base, &[("file_id", Val::Int(2)), ("logical_pages", Val::Int(0)), ("maximum_pages", Val::Int(0))]),
        replace(&base, &[("file_id", Val::Int(3)), ("logical_pages", Val::Null), ("maximum_pages", Val::Null)]),
        replace(
            &base,
            &[("file_id", Val::Int(4)), ("logical_pages", Val::Int(1)), ("maximum_pages", Val::Int(268_435_456))],
        ),
        replace(
            &base,
            &[
                ("file_id", Val::Int(5)),
                ("logical_pages", Val::Int(i64::from(i32::MAX))),
                ("maximum_pages", Val::Int(-1)),
            ],
        ),
        replace(
            &base,
            &[
                ("database_id", Val::Int(2)),
                ("file_id", Val::Int(6)),
                ("database_name", Val::Text("tempdb".into())),
                ("shared", Val::Int(1)),
                ("temporary", Val::Int(1)),
            ],
        ),
        replace(&base, &[("file_id", Val::Int(7)), ("reads", Val::Int(0)), ("writes", Val::Int(0))]),
    ];
    let (mut source, _) = source(
        operational_database_replies(conventional_files, [0, 9_007_199_254_740_993, 9_007_199_254_740_993]),
        &request,
        Some(1),
    );
    let description = source.describe().await.unwrap();
    let snapshot = description.observation.snapshot().unwrap();
    for coverage in &snapshot.sources {
        if coverage.source == culprit_mssql::read_sources::resources::CONFIGURED_LOG_RATES.id {
            assert_eq!(coverage.state, SourceState::Unavailable);
            assert_eq!(coverage.error_code, Some(culprit_model::error::ErrorCode::Unsupported));
        } else if coverage.source == culprit_mssql::suspect_pages::SOURCE {
            assert_eq!(coverage.state, SourceState::NotApplicable);
        } else {
            assert_eq!(coverage.state, SourceState::Collected, "unexpected state for {}", coverage.source);
        }
    }
    let owner = roster.require(&description.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: "scripted-op-conventional".into(), revision: None };
    let records = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let mut file_io = std::collections::BTreeMap::new();
    let mut spaces = 0;
    let mut database_files = 0;
    let mut sequences = 0;
    let mut observed_queues = Vec::new();
    let mut tempdb_version_stores = 0;
    let mut pvs_records = 0;
    for record in records {
        let exported = ExportedRecord::new_in(&description, &capture, record, owner).unwrap();
        assert_eq!(
            serde_json::from_slice::<ExportedRecord>(&serde_json::to_vec(&exported).unwrap()).unwrap(),
            exported
        );
        let TelemetryRecord::Operational(observation) = exported.record else { panic!("operational observation") };
        assert!(observation.is_valid());
        match observation.body {
            ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::OperationalSpace(_),
            )) => {
                spaces += 1;
            }
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlDatabaseFile(_))) => {
                database_files += 1;
            }
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::FileIo(counters))) => {
                file_io.insert(observation.key, *counters);
            }
            ObservationBody::Sequence(seq) => {
                assert_eq!(seq.current, "9007199254740993");
                sequences += 1;
            }
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::Queue(queue))) => {
                assert_eq!(queue.scope, MeasurementScope::Database);
                observed_queues.push((queue.kind, queue.count));
            }
            ObservationBody::CounterSample(sample)
                if observation.source == culprit_mssql::read_sources::resources::VERSION_STORE.id =>
            {
                assert_eq!(sample.value, MeasurementValue::count(9_007_199_254_740_993));
                assert_eq!(sample.unit, CounterUnit::Kibibytes);
                assert_eq!(sample.nature, CounterNature::Gauge);
                assert_eq!(sample.scope, MeasurementScope::Database);
                tempdb_version_stores += 1;
            }
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlPersistentVersionStore(pvs))) => {
                assert_eq!(pvs.off_row_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
                assert_eq!(pvs.minimum_transaction_timestamp.as_deref(), Some("-1"));
                assert_eq!(pvs.off_row_cleanup.started_without_offset.as_deref(), Some("2020-01-01T07:58:30.1533333"));
                pvs_records += 1;
            }
            _ => {}
        }
    }
    assert_eq!(spaces, 2);
    assert_eq!(database_files, 1);
    assert_eq!(file_io.len(), 7);
    assert_eq!(file_io["2:1"].queued_read_ms, Some(Counter::new(9007199254740993)));
    assert_eq!(file_io["2:2"].logical_size, Some(FileSize::NotApplicable));
    assert_eq!(file_io["2:2"].maximum_size, Some(FileSizeLimit::NoGrowth));
    assert_eq!((file_io["2:3"].logical_size.clone(), file_io["2:3"].maximum_size.clone()), (None, None));
    assert_eq!(file_io["2:4"].maximum_size, Some(FileSizeLimit::Bytes { bytes: Counter::new(2_199_023_255_552) }));
    assert_eq!(file_io["2:5"].logical_size, Some(FileSize::Bytes { bytes: Counter::new(17_592_186_036_224) }));
    assert_eq!(file_io["2:6"].kind, FileKind::Temp);
    assert_eq!(file_io["2:6"].scope, FileScope::Server);
    assert_eq!((file_io["2:7"].reads, file_io["2:7"].writes), (Counter::new(0), Counter::new(0)));
    assert_eq!(sequences, 1);
    assert_eq!(tempdb_version_stores, 1);
    assert_eq!(pvs_records, 1);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    // Pass 2: Hyperscale primary (Data, Log, Other, and RBPEX cache "0:0") + complementary queue counts.
    let replica = "91487244-730d-4b83-8e49-d482241c7288";
    let hs = replace(
        &base,
        &[
            ("engine_edition", Val::Int(5)),
            ("database_edition", Val::Text("Hyperscale".into())),
            ("replica_id", Val::Text(replica.into())),
            ("updateability", Val::Text("READ_WRITE".into())),
        ],
    );
    let rbpex_cache = replace(
        &hs,
        &[
            ("database_id", Val::Int(0)),
            ("file_id", Val::Int(0)),
            ("database_name", Val::Null),
            ("file_name", Val::Null),
            ("native_type", Val::Null),
            ("cache", Val::Int(1)),
            ("logical_pages", Val::Null),
            ("maximum_pages", Val::Null),
        ],
    );
    let hs_files = vec![
        hs.clone(),
        replace(&hs, &[("file_id", Val::Int(2)), ("native_type", Val::Text("1".into()))]),
        replace(&hs, &[("file_id", Val::Int(3)), ("native_type", Val::Text("4".into()))]),
        rbpex_cache,
    ];
    let (mut source, _) =
        super::source(operational_database_replies(hs_files, [9_007_199_254_740_993, 0, 0]), &request, Some(1));
    let description = source.describe().await.unwrap();
    let records = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let mut hs_io = std::collections::BTreeMap::new();
    for record in records {
        let exported = ExportedRecord::new_in(&description, &capture, record, owner).unwrap();
        if let TelemetryRecord::Operational(observation) = exported.record {
            match observation.body {
                ObservationBody::Engine(EngineFact::Mssql(MssqlFact::FileIo(counters))) => {
                    assert!(counters.is_valid());
                    hs_io.insert(observation.key, *counters);
                }
                ObservationBody::Engine(EngineFact::Mssql(MssqlFact::Queue(ref queue))) => {
                    assert!(observation.is_valid());
                    assert_eq!(queue.scope, MeasurementScope::Database);
                    observed_queues.push((queue.kind, queue.count));
                }
                _ => {}
            }
        }
    }
    for kind in [QueueKind::MemoryGrants, QueueKind::WorkerTasks, QueueKind::CompilationRequests] {
        for count in [0, 9_007_199_254_740_993] {
            assert!(
                observed_queues.contains(&(kind, Counter::new(count))),
                "missing bound queue {kind:?} count={count}"
            );
        }
    }
    assert_eq!(hs_io["2:1"].context.read, IoAccounting::PageServerResponse);
    assert_eq!(hs_io["2:1"].context.write, IoAccounting::Simulated);
    assert_eq!(hs_io["2:1"].context.replica_id.as_deref(), Some(replica));
    assert_eq!(hs_io["2:2"].context.read, IoAccounting::Unknown);
    assert_eq!(hs_io["2:2"].context.write, IoAccounting::LogServiceWrite);
    assert_eq!(hs_io["2:3"].context.read, IoAccounting::Unknown);
    assert_eq!(hs_io["2:3"].context.write, IoAccounting::Unknown);
    assert_eq!(hs_io["0:0"].scope, FileScope::Server);
    assert_eq!(hs_io["0:0"].context.read, IoAccounting::CachePage);
    assert_eq!(hs_io["0:0"].context.write, IoAccounting::Unknown);
    assert_eq!(hs_io["0:0"].context.replica_id, None);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let hs_ro_log = replace(
        &hs,
        &[
            ("file_id", Val::Int(2)),
            ("native_type", Val::Text("1".into())),
            ("updateability", Val::Text("READ_ONLY".into())),
        ],
    );
    let (mut source, _) = super::source(operational_database_replies(vec![hs_ro_log], [0, 0, 0]), &request, Some(1));
    let description = source.describe().await.unwrap();
    let records = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let ro_log = records
        .into_iter()
        .find_map(|record| match ExportedRecord::new_in(&description, &capture, record, owner).unwrap().record {
            TelemetryRecord::Operational(obs) => match obs.body {
                ObservationBody::Engine(EngineFact::Mssql(MssqlFact::FileIo(counters))) => Some(*counters),
                _ => None,
            },
            _ => None,
        })
        .unwrap();
    assert_eq!(ro_log.context.read, IoAccounting::ReplicaLogAccounting);
    assert_eq!(ro_log.context.write, IoAccounting::ReplicaLogAccounting);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn operational_instance_capture_binds_processor_topology_gauges_and_cpu_counters_through_binding() {
    let roster = culprit_portable_roster::builtin_roster();
    let request = CollectionRequest {
        subject: instance_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget::default(),
    };
    let base_processor = NativeRow::of(&[
        ("host_processors", Val::Int(64)),
        ("online_schedulers", Val::Int(8)),
        ("numa_nodes", Val::Int(2)),
        ("edition", Val::Int(3)),
        ("major", Val::Text("16".into())),
        ("server_name", Val::Text("fixture-machine\\NATIVE".into())),
        ("machine_name", Val::Text("fixture-machine".into())),
        ("process_id", Val::Int(42)),
        ("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into())),
        ("started_at_ticks", Val::Int(100)),
        ("ms_ticks", Val::Int(500)),
        ("process_user_time_ms", Val::Int(9_007_199_254_740_993)),
        ("process_kernel_time_ms", Val::Int(0)),
    ]);

    let (mut source, _) = source(instance_operational_replies(base_processor.clone()), &request, Some(1));
    let description = source.describe().await.unwrap();
    let context = description.snapshot_read_context().unwrap();
    let owner = roster.require(&description.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: "scripted-topology-full".into(), revision: None };
    let records = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let mut gauges = Vec::new();
    let mut cpu_points = 0;
    for record in records {
        let exported = ExportedRecord::new_in(&description, &capture, record, owner).unwrap();
        let TelemetryRecord::Operational(observation) = exported.record else { panic!("operational observation") };
        if observation.source == culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE {
            assert!(observation.is_valid());
            match observation.body {
                ObservationBody::CounterSample(sample) => {
                    assert_eq!(sample.scope, MeasurementScope::Server);
                    assert_eq!(sample.nature, CounterNature::Gauge);
                    assert_eq!(sample.unit, CounterUnit::Count);
                    assert_eq!(sample.reset, ResetMarker::Unknown);
                    gauges.push(sample.value);
                }
                ObservationBody::CounterSet(set) => {
                    let point = MssqlProcessCpuPoint::from_original(&set, &context).unwrap();
                    assert_eq!(point.user_ms(), Some(9_007_199_254_740_993));
                    assert_eq!(point.kernel_ms(), Some(0));
                    cpu_points += 1;
                }
                _ => panic!("unexpected processor topology observation"),
            }
        }
    }
    assert_eq!(gauges, vec![MeasurementValue::count(64), MeasurementValue::count(8), MeasurementValue::count(2),]);
    assert_eq!(cpu_points, 1);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    // Zero visible schedulers still emits the exact gauge integer "0".
    let zero_schedulers = replace(&base_processor, &[("online_schedulers", Val::Int(0)), ("numa_nodes", Val::Int(0))]);
    let (mut source, _) = super::source(instance_operational_replies(zero_schedulers), &request, Some(1));
    let description = source.describe().await.unwrap();
    let records = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let zero_gauges: Vec<MeasurementValue> = records
        .into_iter()
        .filter_map(|record| match ExportedRecord::new_in(&description, &capture, record, owner).unwrap().record {
            TelemetryRecord::Operational(obs)
                if obs.source == culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE =>
            {
                match obs.body {
                    ObservationBody::CounterSample(sample) => Some(sample.value),
                    _ => None,
                }
            }
            _ => None,
        })
        .collect();
    assert_eq!(zero_gauges, vec![MeasurementValue::count(64), MeasurementValue::count(0), MeasurementValue::count(0),]);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn wait_counters_capture_binds_database_server_and_pool_mechanisms_through_binding() {
    let roster = culprit_portable_roster::builtin_roster();
    let wait_row = |name: &str, ms: i64| {
        NativeRow::of(&[
            ("wait_type", Val::Text(name.into())),
            ("waiting_tasks_count", Val::Int(3)),
            ("wait_time_ms", Val::Int(ms)),
            ("signal_wait_time_ms", Val::Int(2)),
            ("max_wait_time_ms", Val::Int(7)),
        ])
    };
    let rbio_names = [
        "RBIO_RG_STORAGE",
        "RBIO_RG_REPLICA",
        "RBIO_RG_LOCALDESTAGE",
        "RBIO_RG_DESTAGE",
        "RBIO_RG_GEOREPLICA",
        "RBIO_RG_STORAGE_CHECKPOINT",
        "RBIO_RG_MIGRATION_TARGET",
    ];

    // 1. Database scope (Azure): all 7 RBIO_RG_* mechanisms + plain LCK_M_S.
    let mut db_wait_rows: Vec<NativeRow> =
        rbio_names.iter().map(|name| wait_row(name, 9_007_199_254_740_993)).collect();
    db_wait_rows.push(wait_row("LCK_M_S", 250));
    let db_replies = vec![
        Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])]),
        Ok(vec![azure_identity_row()]),
        Ok(vec![clock_row(false, "2020-01-01T06:00:01Z")]),
        Ok(vec![azure_pressure_row()]),
        Ok(db_wait_rows),
        Ok(vec![clock_row(false, "2020-01-01T06:00:02Z")]),
        Ok(vec![azure_identity_row()]),
    ];
    let db_request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::WaitCounters,
        ))),
        budget: CollectionBudget::default(),
    };
    let (mut source, _) = source(db_replies, &db_request, Some(1));
    let description = source.describe().await.unwrap();
    let owner = roster.require(&description.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: "scripted-waits-db".into(), revision: None };
    let records = drain_stream(source.as_mut(), TelemetryStream::WaitCounterSamples).await;
    let db_counters: Vec<WaitCounterObservation> = records
        .into_iter()
        .map(|record| {
            let exported = ExportedRecord::new_in(&description, &capture, record, owner).unwrap();
            let TelemetryRecord::WaitCounter(row) = exported.record else { panic!("wait counter") };
            assert!(row.is_valid() && row.is_valid_for(engine_ids::MSSQL));
            assert_eq!(row.scope, MeasurementScope::Database);
            assert_eq!(row.reset, ResetMarker::Unknown);
            row
        })
        .collect();
    for name in rbio_names {
        let row = db_counters.iter().find(|row| row.wait_type == name).unwrap();
        assert_eq!(row.wait_time_ms, Counter::new(9_007_199_254_740_993));
        assert!(row.mechanism.is_some(), "{name}");
    }
    assert_eq!(db_counters.iter().find(|row| row.wait_type == "LCK_M_S").unwrap().mechanism, None);
    assert!(pool::wait_counter_snapshot(&description, db_counters, true).unwrap().is_valid());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    // 2. Server scope (Boxed instance): ASYNC_NETWORK_IO (ClientResultOutput), NET_WAIT (None), LCK_M_S,
    // exact high-bit integers, and inconsistent signal > total waits.
    let member_at = |at: &str| replace(&instance_metadata(), &[("observed_at", Val::Text(at.into()))]);
    let server_replies = |waits: std::result::Result<Vec<NativeRow>, ScriptError>| {
        vec![
            Ok(vec![member_at("2020-01-01T06:00:00Z")]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![clock_row(false, "2020-01-01T06:00:01Z")]),
            waits,
            Ok(vec![clock_row(false, "2020-01-01T06:00:02Z")]),
            Ok(vec![member_at("2020-01-01T06:00:03Z")]),
            Ok(vec![instance_epoch(100)]),
        ]
    };
    let server_request = CollectionRequest {
        subject: instance_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::WaitCounters,
        ))),
        budget: CollectionBudget::default(),
    };
    let high_bit_writelog = replace(
        &wait_row("WRITELOG", 9_007_199_254_740_993),
        &[("waiting_tasks_count", Val::Int(9_007_199_254_740_993))],
    );
    let (mut source, trace) = super::source(
        server_replies(Ok(vec![
            high_bit_writelog,
            wait_row("ASYNC_NETWORK_IO", 100),
            wait_row("NET_WAIT", 200),
            wait_row("LCK_M_S", 250),
            wait_row("BACKGROUND_NATIVE_WAIT", 1),
        ])),
        &server_request,
        Some(1),
    );
    let description = source.describe().await.unwrap();
    let capture = CaptureIdentity { observation_id: "scripted-waits-server".into(), revision: None };
    let records = drain_stream(source.as_mut(), TelemetryStream::WaitCounterSamples).await;
    let server_counters: Vec<WaitCounterObservation> = records
        .into_iter()
        .map(|record| {
            let exported = ExportedRecord::new_in(&description, &capture, record, owner).unwrap();
            assert_eq!(
                serde_json::from_slice::<ExportedRecord>(&serde_json::to_vec(&exported).unwrap()).unwrap(),
                exported
            );
            let TelemetryRecord::WaitCounter(row) = exported.record else { panic!("wait counter") };
            assert!(row.is_valid() && row.is_valid_for(engine_ids::MSSQL));
            assert_eq!(row.scope, MeasurementScope::Server);
            assert_eq!(row.reset, ResetMarker::Unknown);
            row
        })
        .collect();
    let writelog = server_counters.iter().find(|row| row.wait_type == "WRITELOG").unwrap();
    assert_eq!(writelog.wait_time_ms, Counter::new(9_007_199_254_740_993));
    assert_eq!(writelog.waiting_tasks_count, Counter::new(9_007_199_254_740_993));
    let output_wait = server_counters.iter().find(|row| row.wait_type == "ASYNC_NETWORK_IO").unwrap();
    assert_eq!(output_wait.mechanism, Some(WaitMechanism::ClientResultOutput));
    assert_eq!(output_wait.wait_time_ms, Counter::new(100));
    assert_eq!(server_counters.iter().find(|row| row.wait_type == "NET_WAIT").unwrap().mechanism, None);
    assert_eq!(server_counters.iter().find(|row| row.wait_type == "LCK_M_S").unwrap().mechanism, None);
    let inconsistent = server_counters.iter().find(|row| row.wait_type == "BACKGROUND_NATIVE_WAIT").unwrap();
    assert_eq!(inconsistent.wait_time_ms, Counter::new(1));
    assert_eq!(inconsistent.signal_wait_time_ms, Counter::new(2));
    assert_eq!(inconsistent.resource_wait_time_ms(), None);
    assert!(pool::wait_counter_snapshot(&description, server_counters, true).unwrap().is_valid());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);

    let denied = scripted::refusal(culprit_model::error::ErrorCode::PermissionDenied, 300);
    for (input, expected) in [(Ok(vec![]), SourceState::Empty), (Err(denied), SourceState::Unavailable)] {
        let (mut source, trace) = super::source(server_replies(input), &server_request, Some(1));
        let description = source.describe().await.unwrap();
        let snapshot = description.observation.snapshot().unwrap();
        assert_eq!(snapshot.sources[0].state, expected);
        assert_eq!(snapshot.sources[0].records, 0);
        assert!(drain_stream(source.as_mut(), TelemetryStream::WaitCounterSamples).await.is_empty());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }

    // 3. Pool scope (Azure elastic pool): LCK_M_S with PoolCurrent authority.
    let pool_member_at = |at: &str| {
        let base = replace(
            &scripted::pool_member(),
            &[
                ("incarnation", Val::Text("11111111-1111-1111-1111-111111111111".into())),
                ("physical_incarnation", Val::Text("22222222-2222-2222-2222-222222222222".into())),
                ("observed_at", Val::Text(at.into())),
            ],
        );
        let mut cols: Vec<(&str, Val)> = base.columns().map(|(name, value)| (name, value.clone())).collect();
        cols.extend([
            ("selected_database_id", Val::Int(7)),
            ("database_id", Val::Int(7)),
            ("pool_engine_edition", Val::Int(5)),
            ("native_tier", Val::Text("General Purpose".into())),
            ("server_performance_state", Val::Int(1)),
            ("metadata_visibility", Val::Int(1)),
        ]);
        NativeRow::of(&cols)
    };
    let pool_replies = vec![
        Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])]),
        Ok(vec![pool_member_at("2020-01-01T06:00:00Z")]),
        Ok(vec![clock_row(true, "2020-01-01T06:00:01Z")]),
        Ok(vec![scripted::pool_pressure("2020-01-01T06:00:01Z")]),
        Ok(vec![wait_row("LCK_M_S", 250)]),
        Ok(vec![pool_member_at("2020-01-01T06:00:02Z")]),
        Ok(vec![pool_member_at("2020-01-01T06:00:03Z")]),
    ];
    let pool_request = CollectionRequest {
        subject: CollectionSubject::Shared {
            resource: SharedResourceIdentity {
                engine: engine_ids::MSSQL,
                kind: SharedResourceKind::Pool,
                namespace: NativeIdentity::new("fixture-server").qualified("kind", "azure-sql-logical-server"),
                native: NativeIdentity::new("fixture-pool"),
            },
        },
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::WaitCounters,
        ))),
        budget: CollectionBudget::default(),
    };
    let (mut source, _) = super::source(pool_replies, &pool_request, Some(1));
    let description = source.describe().await.unwrap();
    let capture = CaptureIdentity { observation_id: "scripted-waits-pool".into(), revision: None };
    let records = drain_stream(source.as_mut(), TelemetryStream::WaitCounterSamples).await;
    assert_eq!(records.len(), 1);
    let exported = ExportedRecord::new_in(&description, &capture, records[0].clone(), owner).unwrap();
    let TelemetryRecord::WaitCounter(pool_wait) = exported.record else { panic!("wait counter") };
    assert!(pool_wait.is_valid() && pool_wait.is_valid_for(engine_ids::MSSQL));
    assert_eq!(pool_wait.scope, MeasurementScope::Pool);
    assert_eq!(pool_wait.reset, ResetMarker::Unknown);
    assert_eq!(pool_wait.wait_type, "LCK_M_S");
    assert!(pool::wait_counter_snapshot(&description, vec![pool_wait], true).unwrap().is_valid());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
