//! Host-side binding contracts split from `culprit-mssql-provider`'s `query_store` tests.
use culprit_core::{
    ObservationBody, engine_ids,
    facts::{
        EngineFact, MssqlFact,
        mssql::{
            bind_operational_rows, bind_processor_topology, bind_query_compilation, bind_queue, bind_reader_work,
            bind_tuning_row, bind_version_store,
        },
    },
    telemetry::{
        CaptureIdentity, CollectionDescription, ExportedRecord, SettingObservation, SnapshotDataset, SourceContinuity,
        SourceObservation, StateSnapshotDescription, TelemetryRecord, WaitCounterObservation, plan_in,
    },
};
use culprit_model::{
    Counter, DatabaseIdentity, FileKind, MeasurementScope, NativeQueryIdentity, ResetMarker, StateSourceCoverage,
    measurement::CounterUnit,
    native_counters::{CounterNature, NativeCounterSample, NativeCounterSet},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    resources::{CompilationMemory, FileScope, SequenceCapacity},
    runtime_measurement::{
        MeasurementValue, NativeMeasurementKey, RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit,
        StatementReferences, WaitMeasurement,
    },
    waits::WaitMechanism,
    workload::StatementOrigin,
};
use culprit_mssql::{
    activity::WaitSample,
    catalog::settings::{SettingRow, SettingsCatalog},
    operations::{
        queues::{QueueKind, QueueSample},
        storage::{OperationalRows, SequenceReading},
    },
    query_store::{
        RuntimeMeasurement,
        compilation::{MssqlCompilationStage, MssqlCompilationTimings, MssqlQueryCompilation},
        fragment::QueryStoreFragment,
        options::fields as query_store_option_fields,
    },
    read_sources,
    request_work::original::redact_showplan_payload_in,
    resources::{
        files::{MssqlDatabaseFile, StorageFileSizeBasis},
        processor::Topology,
        session_read::{MssqlSessionReadWork, NativeReadSettlement, NativeReadWorkIssue, qualification::CapturedRead},
        space::{OperationalSpace, SpaceReading, StoragePopulation},
    },
    workload_advice::{
        QueryStoreScope,
        capture::{TuningRow, TuningSource},
        originals::NativeQueryHint,
    },
};
use culprit_protocol::{CollectionTarget, ReadQueryMetrics, SourcePartition};
use culprit_read::ClientReadMetrics;
use std::collections::BTreeMap;

const COMPRESS_FROM_BYTES: usize = 32 * 1024;

fn mssql_owner() -> culprit_model::ResolvedEngine {
    culprit_portable_roster::builtin_roster().require(&engine_ids::MSSQL).unwrap()
}

fn compilation_identity() -> NativeQueryIdentity {
    let mut qualifiers = BTreeMap::new();
    qualifiers.insert("context_settings_id".into(), "5".into());
    qualifiers.insert("object_id".into(), "0".into());
    qualifiers.insert("query_hash".into(), "0123456789ABCDEF".into());
    qualifiers.insert("initial_compile_at".into(), "2020-01-01T06:00:00.153333300Z".into());
    NativeQueryIdentity { query_id: "3".into(), qualifiers }
}

fn sample_compilation() -> MssqlQueryCompilation {
    MssqlQueryCompilation {
        identity: compilation_identity(),
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        origin: StatementOrigin::Unknown,
        last_compile_at: "2020-01-01T06:00:30Z".into(),
        compilations: "9007199254740993".into(),
        average_duration_us: 1500.5,
        timings: MssqlCompilationTimings {
            last_duration_us: Some("9007199254740993".into()),
            binding: MssqlCompilationStage {
                average_duration_us: Some(250.5),
                last_duration_us: Some("400".into()),
                average_cpu_us: Some(120.25),
                last_cpu_us: Some(i64::MAX.to_string()),
            },
            optimization: MssqlCompilationStage {
                average_duration_us: Some(1000.25),
                last_duration_us: Some("1800".into()),
                average_cpu_us: Some(0.0),
                last_cpu_us: Some("900".into()),
            },
        },
        memory: Some(CompilationMemory { average_kb: Some(4096.5), last_kb: Some(8192.0), maximum_kb: Some(16384.0) }),
        seconds_since_first_compile: 30,
        reset: ResetMarker::Unknown,
    }
}

#[test]
fn bind_query_compilation_preserves_exact_stage_timings_and_incarnation_keys() {
    let observation = sample_compilation();
    let expected_key = observation.key().unwrap();
    let bound = bind_query_compilation(observation.clone()).unwrap();
    assert!(bound.is_valid());
    assert_eq!(bound.source.as_str(), read_sources::query_store::QUERY_COMPILATION.id);
    assert_eq!(bound.key, expected_key);
    assert!(matches!(
        &bound.body,
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlQueryCompilation(inner))) if **inner == observation
    ));
    for (qualifier, value) in [
        ("context_settings_id", "6"),
        ("object_id", "1999"),
        ("query_hash", "FEDCBA9876543210"),
        ("initial_compile_at", "2020-01-01T06:00:01Z"),
    ] {
        let mut changed = observation.clone();
        changed.identity.qualifiers.insert(qualifier.into(), value.into());
        let bound_changed = bind_query_compilation(changed.clone()).unwrap();
        assert_eq!(bound_changed.key, changed.key().unwrap());
        assert_ne!(bound_changed.key, expected_key, "{qualifier} must distinguish query incarnations");
    }
}

#[test]
fn showplan_redaction_via_plan_policy_matches_native_redactor_and_digests() {
    let owner = mssql_owner();
    for (padding, expected_sha256) in [
        (1, "07654b4ffac86d12efd35ba441ab47540d7d1de1f6797743e82424c0b95949b7"),
        (COMPRESS_FROM_BYTES, "3435b3a0a4140d5a7f3c2d7fceb8f1573f85647988769b6cd3ba20bc3d7e4bd6"),
    ] {
        let xml = format!(
            r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT 'statement-sample🦀'"><QueryPlan><ParameterList><ColumnReference Column="@p" ParameterCompiledValue="'compiled-sample🦀'"/></ParameterList></QueryPlan></StmtSimple></Statements></Batch></BatchSequence>{}</ShowPlanXML>"#,
            " ".repeat(padding)
        );
        let archived = plan_in(&xml, owner.plan_policy());
        let native = redact_showplan_payload_in(&xml, owner.grammar());
        assert_eq!(archived, native);
        let expected = format!(
            r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT &apos;?&apos;"><QueryPlan><ParameterList><ColumnReference Column="@p" ParameterCompiledValue="&apos;?&apos;"/></ParameterList></QueryPlan></StmtSimple></Statements></Batch></BatchSequence>{}</ShowPlanXML>"#,
            " ".repeat(padding),
        );
        let DefinitionPayload::Available { text, sha256, redaction_version } = archived else {
            panic!("expected redacted XML")
        };
        assert_eq!(text, expected);
        assert_eq!(sha256, expected_sha256);
        assert_eq!(redaction_version, 1);
        assert!(!text.contains("statement-sample🦀"));
        assert!(!text.contains("compiled-sample🦀"));
    }
}

#[test]
fn bind_tuning_row_redacts_query_hint_literals_under_mssql_grammar() {
    let owner = mssql_owner();
    let hint_text = "OPTION(USE HINT('fixture-private-canary'))";
    let row = TuningRow::Hint(Box::new(NativeQueryHint {
        hint_id: "1".into(),
        query_id: "3".into(),
        scope: QueryStoreScope::ReplicaGroup { id: "1".into() },
        hint: DefinitionPayload::from_redacted_text(hint_text.into()),
        failures: "9007199254740993".into(),
        last_failure_reason: None,
        native_source: Some(-1),
        native_source_name: Some("USER".into()),
        reset: ResetMarker::Unknown,
    }));
    let TelemetryRecord::Tuning(mut redacted) = bind_tuning_row(row) else { panic!("bound query hint") };
    assert_eq!(redacted.source, TuningSource::Hints.source().name);
    redacted.fact.redact_for_grammar(owner.grammar());
    let serialized = serde_json::to_string(&redacted).unwrap();
    assert!(!serialized.contains("fixture-private-canary"));
    assert!(serialized.contains("9007199254740993"));
}

#[test]
fn query_store_settings_export_contract_preserves_nature_scope_and_json_roundtrip() {
    let owner = mssql_owner();
    let rows: Vec<SettingRow> = query_store_option_fields()
        .map(|(name, nature)| {
            let value = match name {
                "actual_state_desc" | "desired_state_desc" => Some("READ_WRITE".into()),
                "max_storage_size_mb" => Some("2048".into()),
                "current_storage_size_mb" => Some("9007199254740993".into()),
                "readonly_reason" => Some("0".into()),
                _ => None,
            };
            SettingRow::new(SettingsCatalog::QueryStore, name.into(), nature, value)
        })
        .collect();
    assert_eq!(rows.len(), query_store_option_fields().count());
    let values: Vec<SettingObservation> = rows.into_iter().map(SettingObservation::from).collect();
    for (name, nature) in query_store_option_fields() {
        let value = values.iter().find(|value| value.name == name).expect("declared native option alias");
        assert!(value.is_valid());
        assert_eq!(value.nature, nature.into());
        assert_eq!(value.namespace, SettingsCatalog::QueryStore.namespace());
        assert_eq!(value.scope, MeasurementScope::Database);
        assert_eq!(value.default_value, None);
        assert_eq!(value.native_is_default, None);
    }
    let target =
        CollectionTarget::Database(DatabaseIdentity::server(engine_ids::MSSQL, "shop", "fixture.invalid", 1433, None));
    let description = CollectionDescription {
        source: "settings-state".into(),
        target,
        partition: SourcePartition::Target,
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Settings,
            observed_from: "2026-11-10T06:00:00Z".into(),
            observed_until: "2026-11-10T06:00:01Z".into(),
            records: values.len().try_into().unwrap(),
            sources: vec![StateSourceCoverage::collected(
                SettingsCatalog::QueryStore.source().into(),
                values.len().try_into().unwrap(),
            )],
        }),
    };
    assert!(description.target.database().unwrap().incarnation.is_none());
    let capture = CaptureIdentity { observation_id: "native-query-store-settings-options".into(), revision: None };
    for value in values {
        let original = ExportedRecord::new_in(&description, &capture, TelemetryRecord::Setting(value), owner).unwrap();
        assert_eq!(
            serde_json::from_slice::<ExportedRecord>(&serde_json::to_vec(&original).unwrap()).unwrap(),
            original
        );
    }
}

#[test]
fn bind_operational_rows_queues_version_store_topology_and_waits_preserve_native_bounds() {
    let space = SpaceReading {
        key: "log:shop".into(),
        space: OperationalSpace {
            kind: FileKind::Log,
            population: StoragePopulation::DatabaseTransactionLog,
            observed_at: "2026-11-10T06:00:00Z".into(),
            database: Some("shop".into()),
            scope: FileScope::Database,
            native_name: Some("shop_log".into()),
            total_bytes: Some("67108864".into()),
            used_bytes: Some("4194304".into()),
            limit_bytes: None,
            growth_enabled: Some(true),
            reuse_wait: Some("NOTHING".into()),
            parts: Vec::new(),
        },
    };
    let file = MssqlDatabaseFile {
        native_object: "sys.database_files".into(),
        kind: FileKind::Data,
        size_basis: StorageFileSizeBasis::Allocated,
        page_size_bytes: MssqlDatabaseFile::PAGE_SIZE_BYTES,
        observed_at: "2026-11-10T06:00:00Z".into(),
        database: "shop".into(),
        native_database_id: "7".into(),
        file_id: "1".into(),
        file_guid: None,
        native_type: "0".into(),
        type_description: Some("ROWS".into()),
        native_state: "0".into(),
        state_description: Some("ONLINE".into()),
        data_space_id: "1".into(),
        logical_name: "shop".into(),
        size_pages: "1024".into(),
        maximum_size_pages: "-1".into(),
        growth: "8192".into(),
        growth_is_percent: Some(false),
        is_read_only: Some(false),
        filegroup_read_only: Some(false),
        is_sparse: Some(false),
        database_is_snapshot: Some(false),
        used_pages: Some("512".into()),
    };
    let sequence = SequenceReading {
        key: "seq:1".into(),
        capacity: SequenceCapacity {
            name: "dbo.culprit_sequence".into(),
            table: None,
            current: "9007199254740993".into(),
            increment: "1".into(),
            minimum: "1".into(),
            maximum: i64::MAX.to_string(),
            cycles: false,
            allocated: true,
        },
    };

    for (source, rows) in [
        (culprit_mssql::operations::storage::LOG_CAPACITY.name, OperationalRows::Spaces(vec![space.clone()])),
        (
            culprit_mssql::operations::storage::FILE_CAPACITY.name,
            OperationalRows::Files { spaces: vec![space], files: vec![file] },
        ),
        (read_sources::catalog::SEQUENCE_CAPACITY.id, OperationalRows::Sequences(vec![sequence])),
    ] {
        let observations = bind_operational_rows(source, rows).unwrap();
        assert!(!observations.is_empty());
        assert!(observations.iter().all(|row| row.is_valid()), "source {source}");
        if source == read_sources::catalog::SEQUENCE_CAPACITY.id {
            assert!(observations.iter().any(|row| matches!(
                &row.body,
                ObservationBody::Sequence(seq) if seq.current == "9007199254740993"
            )));
        }
    }

    for kind in [QueueKind::MemoryGrants, QueueKind::WorkerTasks, QueueKind::CompilationRequests] {
        for count in ["0", "9007199254740993"] {
            let queue = QueueSample {
                kind,
                count: count.into(),
                scope: MeasurementScope::Database,
                unattributed_count: "0".into(),
                longest_wait_ms: None,
                minimum_wait_ms: 1000,
            };
            let bound = bind_queue(queue);
            assert!(bound.is_valid(), "{kind:?} count={count}");
        }
    }

    let store = NativeCounterSample::gauge(
        "tempdb-version-store",
        128,
        CounterUnit::Kibibytes,
        MeasurementScope::Database,
        "sys.dm_tran_version_store_space_usage",
        "reserved_space_kb",
    );
    assert!(bind_version_store(store).is_valid());

    let topology = Topology::new(8, 8, 2, None).unwrap();
    let topology_observations = bind_processor_topology(&topology).unwrap();
    assert_eq!(topology_observations.len(), 3);
    assert!(topology_observations.iter().all(|row| {
        row.is_valid()
            && matches!(&row.body, ObservationBody::CounterSample(value) if value.scope == MeasurementScope::Server)
    }));

    let instance_id = digest(b"fixture-machine\\NATIVE");
    let instance_epoch = digest(b"fixture-epoch-100");
    let mut cpu_qualifiers = BTreeMap::new();
    cpu_qualifiers.insert("kind".into(), culprit_mssql::resources::processor::MSSQL_PROCESS_CPU_KIND.into());
    cpu_qualifiers.insert("native_object".into(), culprit_mssql::resources::processor::MSSQL_PROCESS_CPU_OBJECT.into());
    cpu_qualifiers.insert("instance_id".into(), instance_id);
    cpu_qualifiers.insert("instance_epoch".into(), instance_epoch.clone());
    let mut cpu_props = BTreeMap::new();
    cpu_props.insert("started_at_ticks".into(), "100".into());
    cpu_props.insert("sample_ms_ticks".into(), "500".into());
    cpu_props.insert("observed_at".into(), "2020-01-01T06:00:00.000000000Z".into());
    let cpu_set = NativeCounterSet {
        identity: culprit_model::NativeIdentity { id: "42".into(), qualifiers: cpu_qualifiers },
        scope: MeasurementScope::Server,
        properties: cpu_props,
        counters: vec![
            NativeCounterSample {
                key: "process_user_time_ms".into(),
                value: culprit_model::native_counters::MeasurementValue::Integer("9007199254740993".into()),
                unit: CounterUnit::Milliseconds,
                nature: CounterNature::Cumulative,
                scope: MeasurementScope::Server,
                reset: ResetMarker::Generation(instance_epoch.clone()),
                native_object: culprit_mssql::resources::processor::MSSQL_PROCESS_CPU_OBJECT.into(),
                native_name: "process_user_time_ms".into(),
                native_instance: None,
                native_type: None,
            },
            NativeCounterSample {
                key: "process_kernel_time_ms".into(),
                value: culprit_model::native_counters::MeasurementValue::Integer("0".into()),
                unit: CounterUnit::Milliseconds,
                nature: CounterNature::Cumulative,
                scope: MeasurementScope::Server,
                reset: ResetMarker::Generation(instance_epoch),
                native_object: culprit_mssql::resources::processor::MSSQL_PROCESS_CPU_OBJECT.into(),
                native_name: "process_kernel_time_ms".into(),
                native_instance: None,
                native_type: None,
            },
        ],
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
    };
    let boxed_topology = Topology::new(64, 8, 2, Some(cpu_set)).unwrap();
    let boxed_observations = bind_processor_topology(&boxed_topology).unwrap();
    assert_eq!(boxed_observations.len(), 4);
    assert!(boxed_observations.iter().all(culprit_core::Observation::is_valid));
    let gauge_value = |index: usize| {
        let ObservationBody::CounterSample(value) = &boxed_observations[index].body else { panic!("counter") };
        value
    };
    assert_eq!(gauge_value(0).value, culprit_model::native_counters::MeasurementValue::Integer("64".into()));
    assert_eq!(gauge_value(1).value, culprit_model::native_counters::MeasurementValue::Integer("8".into()));
    assert_eq!(gauge_value(2).value, culprit_model::native_counters::MeasurementValue::Integer("2".into()));
    assert!(boxed_observations[..3].iter().all(|row| matches!(
        &row.body,
        ObservationBody::CounterSample(value)
            if value.scope == MeasurementScope::Server
                && value.nature == CounterNature::Gauge
                && value.unit == CounterUnit::Count
                && value.reset == ResetMarker::Unknown
    )));
    let zero_schedulers = Topology::new(64, 0, 0, None).unwrap();
    let zero_observations = bind_processor_topology(&zero_schedulers).unwrap();
    let ObservationBody::CounterSample(zero_gauge) = &zero_observations[1].body else { panic!("counter") };
    assert_eq!(zero_gauge.value, culprit_model::native_counters::MeasurementValue::Integer("0".into()));

    for scope in [MeasurementScope::Database, MeasurementScope::Server, MeasurementScope::Pool] {
        let wait = WaitSample {
            name: "LCK_M_S".into(),
            scope,
            waiting_tasks_count: Counter::new(5),
            wait_time_ms: Counter::new(250),
            signal_wait_time_ms: Counter::new(10),
            max_wait_time_ms: Counter::new(80),
        };
        let bound_wait = WaitCounterObservation::from(wait);
        assert!(bound_wait.is_valid());
        assert!(bound_wait.is_valid_for(culprit_mssql::ID));
        assert_eq!(bound_wait.scope, scope);
        assert_eq!(bound_wait.reset, ResetMarker::Unknown);
    }

    let output_wait = WaitCounterObservation::from(WaitSample {
        name: "ASYNC_NETWORK_IO".into(),
        scope: MeasurementScope::Server,
        waiting_tasks_count: Counter::new(3),
        wait_time_ms: Counter::new(100),
        signal_wait_time_ms: Counter::new(2),
        max_wait_time_ms: Counter::new(7),
    });
    assert_eq!(output_wait.mechanism, Some(WaitMechanism::ClientResultOutput));
    assert_eq!(output_wait.wait_type, "ASYNC_NETWORK_IO");
    assert_eq!(output_wait.wait_time_ms, "100");
    assert_eq!(output_wait.reset, ResetMarker::Unknown);
    let plain_net_wait = WaitCounterObservation::from(WaitSample {
        name: "NET_WAIT".into(),
        scope: MeasurementScope::Server,
        waiting_tasks_count: Counter::new(3),
        wait_time_ms: Counter::new(200),
        signal_wait_time_ms: Counter::new(2),
        max_wait_time_ms: Counter::new(7),
    });
    assert_eq!(plain_net_wait.mechanism, None);
    for name in [
        "RBIO_RG_STORAGE",
        "RBIO_RG_REPLICA",
        "RBIO_RG_LOCALDESTAGE",
        "RBIO_RG_DESTAGE",
        "RBIO_RG_GEOREPLICA",
        "RBIO_RG_STORAGE_CHECKPOINT",
        "RBIO_RG_MIGRATION_TARGET",
    ] {
        let bound = WaitCounterObservation::from(WaitSample {
            name: name.into(),
            scope: MeasurementScope::Database,
            waiting_tasks_count: Counter::new(3),
            wait_time_ms: Counter::new(9_007_199_254_740_993),
            signal_wait_time_ms: Counter::new(2),
            max_wait_time_ms: Counter::new(7),
        });
        assert!(bound.is_valid_for(culprit_mssql::ID), "{name}");
        assert_eq!(bound.wait_time_ms, "9007199254740993");
        assert_eq!(bound.reset, ResetMarker::Unknown);
        assert!(bound.mechanism.is_some(), "{name}");
    }
    let valid_wire = WaitCounterObservation {
        mechanism: None,
        source: "waits".into(),
        wait_type: "WRITELOG".into(),
        scope: MeasurementScope::Database,
        reset: ResetMarker::Unknown,
        waiting_tasks_count: "0".into(),
        wait_time_ms: "1".into(),
        signal_wait_time_ms: "0".into(),
        max_wait_time_ms: "1".into(),
    };
    assert!(valid_wire.is_valid());
    for bad in ["-1", "1.5", "18446744073709551616", "", "NaN"] {
        let mut invalid = valid_wire.clone();
        invalid.wait_time_ms = bad.into();
        assert!(!invalid.is_valid(), "{bad}");
    }
    let mut invalid_reset = valid_wire;
    invalid_reset.reset = ResetMarker::At("unknown-time".into());
    assert!(!invalid_reset.is_valid());
}

#[test]
fn query_store_fragments_and_reader_work_bind_into_telemetry_contracts() {
    let runtime = QueryStoreFragment::QueryRuntime(RuntimeMeasurement {
        key: NativeMeasurementKey {
            native: culprit_model::NativeIdentity::new("1000"),
            references: StatementReferences::default(),
            cohort: None,
        },
        executions: "9007199254740993".into(),
        metrics: vec![RuntimeMetric {
            key: RuntimeMetricKey::Duration,
            unit: RuntimeMetricUnit::Microseconds,
            average: Some(1000.0),
            last: Some(MeasurementValue::Integer("1000".into())),
            minimum: Some(MeasurementValue::Integer("1000".into())),
            maximum: Some(MeasurementValue::Integer("1000".into())),
            standard_deviation: Some(0.0),
        }],
        page_server_reads: None,
        first_execution_at: Some("2020-01-01T06:00:00.153333300Z".into()),
        last_execution_at: Some("2020-01-01T06:00:01.306666700Z".into()),
    });
    let TelemetryRecord::QueryRuntime(bound_runtime) = TelemetryRecord::from(runtime) else {
        panic!("runtime fragment")
    };
    assert!(bound_runtime.is_valid());
    assert_eq!(bound_runtime.executions, "9007199254740993");

    let wait = QueryStoreFragment::QueryWaits(WaitMeasurement {
        key: NativeMeasurementKey {
            native: culprit_model::NativeIdentity::new("19"),
            references: StatementReferences::default(),
            cohort: None,
        },
        category: "250".into(),
        unit: RuntimeMetricUnit::Milliseconds,
        category_description: Some("Future wait category".into()),
        outcome_description: Some("Aborted".into()),
        total: MeasurementValue::Integer("9007199254740993".into()),
        average: Some(25.0),
        minimum: Some(MeasurementValue::Integer("10".into())),
        maximum: Some(MeasurementValue::Integer("9007199254740993".into())),
        last: Some(MeasurementValue::Integer("9007199254740993".into())),
        standard_deviation: Some(0.75),
    });
    let TelemetryRecord::QueryWaits(bound_wait) = TelemetryRecord::from(wait) else { panic!("wait fragment") };
    assert!(bound_wait.is_valid());
    assert_eq!(bound_wait.category, "250");

    let metric = ReadQueryMetrics {
        template_id: digest(b"SELECT @P1 AS label"),
        statement: DefinitionPayload::sql_with_grammar("SELECT @P1 AS label", mssql_owner().grammar()),
        completed_tasks: 2,
        failures: 0,
        timeouts: 0,
        cancellations: 0,
        unconfirmed_cancellations: 0,
        stop_causes: vec![],
        rows_decoded: "2".into(),
        charged_value_bytes: "32".into(),
        client_elapsed_ms: 1.5,
    };
    let settled = bind_reader_work(CapturedRead {
        client: ClientReadMetrics {
            connection_work: None,
            active_tasks: 0,
            untracked_tasks: 0,
            templates: vec![metric.clone()],
        },
        session: None,
    });
    assert!(settled.is_valid());
    assert!(!settled.has_unconfirmed_work());
    let summary = settled.summary(None).unwrap();
    let summary_json = serde_json::to_value(&summary).unwrap();
    assert_eq!(summary_json["templates"].as_array().unwrap().len(), 1);
    assert_eq!(summary_json["templates"][0]["statement"]["state"], "unavailable");
    assert!(!serde_json::to_string(&summary).unwrap().contains("SELECT @P1 AS label"));

    let unconfirmed_session = bind_reader_work(CapturedRead {
        client: ClientReadMetrics {
            connection_work: None,
            active_tasks: 0,
            untracked_tasks: 0,
            templates: vec![metric],
        },
        session: Some(MssqlSessionReadWork {
            qualification_work: None,
            settlement: NativeReadSettlement::Unconfirmed,
            issue: Some(NativeReadWorkIssue::MissingFinalObservation),
            interval: None,
        }),
    });
    assert!(unconfirmed_session.is_valid());
    assert!(unconfirmed_session.has_unconfirmed_work());
}
