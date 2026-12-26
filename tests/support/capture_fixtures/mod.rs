//! Offline captures exercised by Workspace unit tests, integration tests and sample exporters.

use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_mssql::query_store::compilation::{MssqlCompilationStage, MssqlCompilationTimings, MssqlQueryCompilation};
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;

use culprit_mssql_portable::capture::MssqlDataset;

use culprit_core::evidence::RangeManifest;
use culprit_core::telemetry::*;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::evidence::{BatchManifest, RowReceipt};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, CaptureIdentity, CaptureRevision, NativeActivityIdentity,
    coverage::StateSourceCoverage,
    identity::{NativeQueryIdentity, SharedResourceKind},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    resources::{ResourceLimitBasis, ResourceMetricSample, ResourceStatistic, ResourceUnit},
    time::SourceContinuity,
    workload::StatementOrigin,
};
use culprit_protocol::{CollectionTarget, SampleHistoryDescription, activity::ActivityCounters};

pub mod activity;
#[path = "../analyses_of_a_revision.rs"]
pub mod analyses_of_a_revision;
pub mod backup_history;
#[cfg(test)]
pub mod baseline_profile;
pub mod blocking;
pub mod busy_query_history;
pub mod cache_entry_memory;
pub mod cached_runtime;
pub mod cdc;
pub mod change_capture;
pub mod change_feed;
pub mod cleanup;
pub mod clickhouse;
pub mod collector_connections;
pub mod columnstore;
pub mod columnstore_rowgroups;
#[cfg(any(test, feature = "collector"))]
pub mod commit_pipeline;
pub mod compilation_definitions;
pub mod compilation_intervals;
pub mod completed_spills;
pub mod configured_log_rates;
pub mod connection_outcomes;
pub mod counter_ratios;
pub mod current_execution_profile;
pub mod current_request_work;
pub mod database_properties;
pub mod deadlocks;
pub mod derived_diagnoses;
pub mod diagnostic_originals;
pub mod diagnostics;
pub mod failing_hours;
pub mod file_io;
pub mod full_text_populations;
pub mod galera;
#[cfg(any(test, feature = "collector"))]
pub mod global_settings_findings;
pub mod grant_output;
pub mod group_replication;
pub mod hyperscale_log_components;
pub mod incident_history;
pub mod index_configuration;
pub mod indexed_views;
pub mod informational;
pub mod instance_resources;
pub mod interval_reads;
pub mod investigations;
#[cfg(any(test, feature = "collector"))]
pub mod job_executions;
pub mod jobs;
pub mod maintenance_blocking;
pub mod maintenance_progress;
pub mod managed_instance_resources;
pub mod memory_clerks;
pub mod metadata_queue;
pub mod mssql_agent_jobs;
pub mod mssql_metadata_queue;
pub mod mssql_schema_catalogs;
pub mod mysql_digest;
pub mod mysql_events;
pub mod mysql_metadata_context;
pub mod native_failures;
pub mod numa_nodes;
pub mod object_definitions;
pub mod observations;
pub mod output_blocking;
pub mod output_grant;
pub mod own_reports;
pub mod page_server_reads;
pub mod page_task_holders;
pub mod page_waits;
pub mod page_writers;
pub mod performance_counters;
pub mod pool_settings;
pub mod queries;
pub mod query_cohorts;
pub mod query_compilation_followup;
pub mod query_populations;
#[cfg(feature = "collector")]
pub mod readable_resource_history;
pub mod readable_secondary_recovery;
#[cfg(any(test, feature = "collector"))]
pub mod relational_input_question;
pub mod replication;
pub mod request_memory;
pub mod resource_io;
pub mod session_census;
pub mod session_memory;
#[cfg(any(test, feature = "collector"))]
pub mod settings_findings;
pub mod source_overhead;
pub mod source_partitions;
pub mod statement_grants;
pub mod statement_work;
pub mod storage;
pub mod suspect_pages;
pub mod table_cdc;
pub mod table_full_text;
pub mod table_memory;
pub mod table_storage;
pub mod table_temporal;
pub mod task_space;
pub mod tempdb_metadata_memory;
pub mod temporary_resources;
pub mod transaction_metadata;
#[cfg(test)]
pub mod transaction_metadata_xmin;
pub mod tuning;
pub mod wait_counters;
pub mod window;
pub mod window_parts;
pub mod worker_starvation;

pub use culprit_core::telemetry::fixture::{ReadOnlyFixture, Recovery};

/// MySQL and MariaDB recognize this capture as one read of a replication group, with the frame that it was read in.
fn assert_replication_capture(source: &CollectionDescription) {
    let SourceObservation::Snapshot { snapshot, scope: Some(culprit_core::facts::EngineFact::Mysql(fact)), .. } =
        &source.observation
    else {
        panic!("a read with the scope of its engine")
    };
    assert!(fact.replication_capture(source, snapshot).is_some());
}

/// A read as the collector captured it, for a report that holds it. Tests of the Outbox and the stores check receipts.
pub fn captured_read(
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
    sequence: usize,
) -> CapturedOperationalRead {
    let capture = CaptureIdentity {
        observation_id: format!("captured-read-{sequence}"),
        revision: Some(CaptureRevision {
            outbox_id: "captured-read-outbox".into(),
            owner_epoch: "1".into(),
            sequence: sequence.to_string(),
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&source.target.engine()).unwrap();
    let positions = (0..).zip(&records).map(|(ordinal, row)| {
        let row = ExportedRecord::new_in(&source, &capture, row.clone(), owner).unwrap();
        culprit_protocol::captured_snapshot::CapturedSnapshotPosition::from_export(&row, ordinal).unwrap()
    });
    let positions = positions.collect();
    let observations = records.into_iter().map(|row| match row {
        TelemetryRecord::Operational(row) => row,
        _ => panic!("not an operational row"),
    });
    let observations = observations.collect();
    let reference = culprit_protocol::DiagnosticCaptureRef {
        manifest_sha256: digest(format!("captured-read-manifest-{sequence}").as_bytes()).into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
        capture,
    };
    VerifiedOperationalRead::captured(source, reference, positions, observations, true).unwrap().into_read()
}

pub fn assert_memory_participants_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    assert_operational_capture(capture, source, records);
    let dataset = source.observation.snapshot().expect("native memory snapshot").dataset;
    match &source.target {
        CollectionTarget::Database(_) => {
            assert_eq!(dataset, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)))
        }
        CollectionTarget::ConfiguredConnection(_) => panic!("native memory fixture cannot represent collector control"),
        CollectionTarget::Shared(resource) => {
            assert_eq!(dataset, SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::SessionMemory)));
            assert_eq!(resource.kind, SharedResourceKind::Instance);
        }
    }
}

pub fn assert_statement_work_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    assert_operational_capture(capture, source, records);
    assert!(source.target.database().is_some());
    assert_eq!(source.observation.snapshot().unwrap().dataset, SnapshotDataset::StatementCounters);
    let rows = capture
        .records()
        .iter()
        .map(|row| match &row.row().record {
            TelemetryRecord::Operational(observation) => observation.clone(),
            _ => panic!("native counter point"),
        })
        .collect();
    assert!(SourceObservation::statement_counter_snapshot(source, rows).unwrap().is_valid());
}

/// A capture may hold this row: it passes every check that a saved row goes through.
pub fn assert_saves(source: &CollectionDescription, record: &TelemetryRecord) {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&source.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: "fixture".into(), revision: None };
    ExportedRecord::new_in(source, &capture, record.clone(), owner).unwrap();
}
pub fn assert_operational_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    let roster = culprit_portable_roster::builtin_roster();
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    assert_eq!(capture.source(), source);
    assert_eq!(capture.records().len(), records.len());
    let mut identities = std::collections::BTreeSet::new();
    for record in records {
        let expected = ExportedRecord::new_in(
            source,
            capture.capture(),
            record.clone(),
            roster.require(&source.target.engine()).unwrap(),
        )
        .unwrap();
        let actual = capture.records().iter().find(|row| row.row() == &expected).expect("exact native participant");
        assert!(identities.insert(actual.row().record_id.as_ref()));
        assert_redacted_definition_payloads(&actual.row().record);
    }
}

fn assert_redacted_definition_payloads(record: &TelemetryRecord) {
    for definition in record.definition_payloads() {
        if let DefinitionPayload::Available { text, .. } = definition.payload {
            assert!(!text.contains("9264"), "unredacted fixture literal in {}", definition.pointer);
        }
    }
}

pub fn fixture() -> (RangeManifest, ExportedRecord) {
    let roster = culprit_portable_roster::builtin_roster();
    let source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "db",
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        source: "resources".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::retained_samples(SampleHistoryDescription {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
            observed_at: "2020-01-01T06:02:00Z".into(),
            available_from: Some("2020-01-01T05:00:00Z".into()),
            available_until: Some("2020-01-01T06:01:30Z".into()),
            expected_samples: 1,
            nominal_period_ms: Some(15000),
        }),
    };
    let capture = CaptureIdentity {
        observation_id: "native-observation".into(),
        revision: Some(CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: "2".into() }),
    };
    let record = TelemetryRecord::from(ResourceMeasurement {
        replica_role: None,
        data_io_accounting: culprit_model::resources::DataIoAccounting::Unknown,
        at: "2020-01-01T06:00:15Z".into(),
        replica_id: Some("primary".into()),
        metrics: vec![ResourceMetricSample {
            key: "cpu".into(),
            unit: ResourceUnit::Percent,
            scope: culprit_model::MeasurementScope::Database,
            statistic: ResourceStatistic::Mean,
            period_ms: Some(15000),
            limit_basis: ResourceLimitBasis::DatabaseLimit,
            value: Some(12.5),
        }],
    });
    let row =
        ExportedRecord::new_in(&source, &capture, record, roster.require(&source.target.engine()).unwrap()).unwrap();
    let mut bytes = serde_json::to_vec(&row).unwrap();
    bytes.push(b'\n');
    let sha256 = digest(&bytes);
    let batch = BatchManifest {
        batch_id: row.batch_id.clone(),
        stream: row.record.stream(),
        object: format!("payloads/{sha256}.ndjson"),
        sha256,
        bytes: bytes.len() as u64,
        rows: vec![RowReceipt::from_export(&row, 1).unwrap()],
        delivery_required: true,
    };
    let contract =
        Contract::new("pipeline".into(), "shard-0".into(), "fixture:test".into(), digest(b"schema")).unwrap();
    let range_id = digest(&serde_json::to_vec(&(&contract, &capture)).unwrap());
    let manifest = RangeManifest {
        capture_manifest_sha256: culprit_model::plan::digest(b"fixture-manifest"),
        investigation: None,
        partial: None,
        contract,
        range_id,
        capture,
        reference_coverage: ObservationReferences::default().coverage(true, Some(&source)),
        source,
        collected_from: "2020-01-01T12:00:00Z".into(),
        collected_until: "2020-01-01T12:00:01Z".into(),
        source_queries: 0,
        read_metrics: None,
        batches: vec![batch],
        advances: vec![],
    };
    (manifest, row)
}

pub fn query_compilation_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut manifest, _) = fixture();
    let source = culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id;
    manifest.source.source = "query-compilation-fixture".into();
    manifest.source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)),
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        records: 1,
        sources: vec![StateSourceCoverage::collected(source.into(), 1)],
    });
    let compilation = MssqlQueryCompilation {
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        origin: StatementOrigin::Unknown,
        identity: NativeQueryIdentity {
            query_id: "42".into(),
            qualifiers: [
                ("context_settings_id".into(), "5".into()),
                ("object_id".into(), "0".into()),
                ("query_hash".into(), "0123456789ABCDEF".into()),
                ("initial_compile_at".into(), "2020-01-01T06:00:00.153333300Z".into()),
            ]
            .into(),
        },
        last_compile_at: "2020-01-01T11:59:00.1533333Z".into(),
        compilations: Counter::new(9_007_199_254_740_993),
        average_duration_us: 1500.5,
        timings: MssqlCompilationTimings {
            last_duration_us: Some(Counter::new(9_007_199_254_740_993)),
            binding: MssqlCompilationStage {
                average_duration_us: Some(25.5),
                last_duration_us: Some(Counter::new(0)),
                average_cpu_us: None,
                last_cpu_us: Some(Counter::new(9_007_199_254_740_994)),
            },
            optimization: MssqlCompilationStage {
                average_duration_us: Some(1000.25),
                last_duration_us: Some(Counter::new(2800)),
                average_cpu_us: Some(0.0),
                last_cpu_us: Some(Counter::new(900)),
            },
        },
        memory: Some(culprit_model::resources::CompilationMemory {
            average_kb: Some(32768.5),
            last_kb: Some(16384.0),
            maximum_kb: Some(65536.0),
        }),
        seconds_since_first_compile: 21600,
        reset: culprit_model::ResetMarker::Unknown,
    };
    let record = TelemetryRecord::Operational(culprit_core::Observation::sample(
        source,
        compilation.key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlQueryCompilation(Box::new(compilation)),
        )),
    ));
    (manifest.source, vec![record])
}

/// Models a scan retaining its already-acquired exact definition, not a standalone counter reader fetching SQL.
pub fn query_compilation_policy_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let (source, mut records) = query_compilation_evidence();
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlQueryCompilation(native),
            )),
        ..
    }) = &mut records[0]
    else {
        unreachable!()
    };
    native.statement = DefinitionPayload::sql_with_grammar(
        &format!(
            "SELECT {} FROM dbo.orders WHERE token='private-compilation-value' OPTION (RECOMPILE)",
            vec!["[field]"; 300].join(", ")
        ),
        roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
    );
    native.origin = StatementOrigin::Application;
    native.compilations = Counter::new(12);
    native.average_duration_us = 500_000.0;
    (source, records)
}

pub fn activity_sample() -> ActivityObservation {
    ActivityObservation {
        session_context: None,
        blocking_status: culprit_protocol::ActivityBlockingStatus::Known,
        waiting_on_lock: None,
        key: ActivityKey {
            session: NativeActivityIdentity { id: "61".into(), generation: "2020-01-01T07:00:00.1533333".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "request-1".into() }),
            transaction: None,
        },
        idle: false,
        scope: ActivityScopeBasis::RequestDatabase,
        state: "running".into(),
        database: Some("db".into()),
        command: Some("SELECT".into()),
        last_request_age_ms: None,
        open_transactions: Some(0),
        elapsed_ms: Some(Counter::new(420_000)),
        transaction_age_ms: None,
        session_counters: ActivityCounters::default(),
        request_counters: Some(ActivityCounters::default()),
        wait: None,
        query_hash: None,
        code: None,
        statement_identity: None,
        client: None,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        previous: None,
        statement_maintenance: None,
    }
}
