//! Reproduce retained originals and CLI and MCP inputs from the same native builders.
//! Re-record explicitly with CULPRIT_UPDATE_FRONT_DOOR_CAPTURES=1 and the recorded_captures tests.
use crate::capture_fixtures as native;
use culprit_core::telemetry::{
    CollectionDescription, CollectionSelection, ExportedRecord, ObjectDefinitionRecord, SourceReadExecutionScope,
    SourceReadFocus, TelemetryRecord,
};
use culprit_model::{CaptureIdentity, advice_sql::for_any_reader};
use culprit_portable_roster::engine_ids;
use culprit_postgres_knowledge::transaction_metadata::TransactionMetadataWait;
use culprit_protocol::TelemetryStream;
use culprit_workspace::fixture_admission::{
    cases::*,
    recorded::{
        self, CAPTURES, CompilationDefinitionCase, MaintenanceBlockingFixture, OutputBlockingFixture,
        PageServerReadCase,
    },
};
use flate2::{Compression, GzBuilder};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{
    Value,
    value::{RawValue, to_raw_value},
};
use std::{
    collections::{BTreeMap, HashMap},
    fmt::Debug,
};

#[derive(Default)]
struct Corpus(BTreeMap<String, Box<RawValue>>);

impl Corpus {
    fn add<T: Serialize + DeserializeOwned>(&mut self, key: impl Into<String>, value: T) {
        let key = key.into();
        let data = to_raw_value(&value).unwrap_or_else(|error| panic!("could not serialize {key}: {error}"));
        serde_json::from_str::<T>(data.get()).unwrap_or_else(|error| panic!("could not replay {key}: {error}"));
        assert!(self.0.insert(key.clone(), data).is_none(), "duplicate capture {key}");
    }
    fn cases<C: Copy + Debug, T: Serialize + DeserializeOwned>(
        &mut self,
        key: &str,
        cases: impl IntoIterator<Item = C>,
        build: impl Fn(C) -> T,
    ) {
        for case in cases {
            self.add(format!("{key}-{case:?}"), build(case));
        }
    }

    fn write(&self) {
        let mut dest = GzBuilder::new().mtime(0).write(Vec::new(), Compression::best());
        serde_json::to_writer(&mut dest, &self.0).unwrap();
        std::fs::write(CAPTURES, dest.finish().unwrap()).unwrap();
    }
}

fn update_requested() -> bool {
    std::env::var("CULPRIT_UPDATE_FRONT_DOOR_CAPTURES").as_deref() == Ok("1")
}

fn check_retained_original(name: &str, original: impl Serialize) {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/retained").join(format!("{name}.json"));
    let mut expected = serde_json::to_string_pretty(&original).unwrap();
    expected.push('\n');
    if update_requested() {
        std::fs::write(&path, &expected).unwrap();
    }
    assert!(std::fs::read_to_string(path).unwrap() == expected, "retained original changed: {name}");
}

#[test]
fn retained_originals_match_their_native_builders() {
    let (mut source, output) = native::derived_diagnoses::derived_diagnosis_output(false, false);
    let culprit_core::telemetry::SourceObservation::DerivedDiagnosis(header) = &mut source.observation else {
        panic!("expected a derived diagnosis");
    };
    let [finding] = output.findings.as_slice() else { panic!("expected a single finding") };
    // This sample retains just the finding from the analysis and its original input reference.
    header.counts.incidents = 0;
    header.counts.changes = 0;
    check_retained_original("finding", (&source, finding));
    check_retained_original("query_reference", &finding.inputs[0]);
    check_retained_original("blocking_context", native::blocking::blocking_evidence_with_backend_context());
    check_retained_original(
        "clickhouse_source",
        native::current_request_work::clickhouse_current_request_work_evidence().0,
    );
    check_retained_original("session_memory", native::session_memory::session_memory_evidence_cases().remove(0));
    let postgres = native::statement_work::statement_work_evidence_cases().remove(1);
    check_retained_original("statement_work", postgres);
    let definition = native::mysql_metadata_context::metadata_lock_original();
    check_retained_original("mysql_metadata_lock_question", question(definition.focus, definition.execution));
    let recovery = native::readable_secondary_recovery::readable_secondary_original(engine_ids::POSTGRES);
    check_retained_original("postgres_secondary_recovery_question", question(recovery.focus, recovery.execution));
    let metadata = native::transaction_metadata::transaction_metadata_original(TransactionMetadataWait::Subtransaction);
    check_retained_original("postgres_transaction_metadata_question", question(metadata.focus, metadata.execution));
}

/// What the tests of SQL Server's adapter read.
#[cfg(all(feature = "mssql", debug_assertions))]
#[tokio::test]
async fn retained_inputs_of_sql_servers_adapter_match_their_native_builders() {
    use native::{
        activity, cache_entry_memory, current_execution_profile as profile, investigations,
        object_definitions::tvp_loops::{TvpLoopCase, tvp_loop_evidence},
        output_grant, page_task_holders, page_writers, query_compilation_followup, readable_secondary_recovery,
        relational_input_question as relational, temporary_resources, worker_starvation,
    };
    let [cache_entry, _] = cache_entry_memory::cache_entry_memory_comparison_evidence();
    check_retained_original("mssql_cache_entry_memory", cache_entry);
    let holders = page_task_holders::PageTaskHolderCase::QualifiedBoth;
    check_retained_original("mssql_page_task_holders", page_task_holders::page_task_holder_evidence(holders));
    let writers = page_writers::PageWriterCase::TargetWriter;
    check_retained_original("mssql_page_writers", page_writers::page_writer_evidence(writers));
    check_retained_original("mssql_retained_plan", tvp_loop_evidence(TvpLoopCase::MissingBinding));
    check_retained_original("mssql_scalar_blocking", activity::scalar_blocking_activity_evidence());
    check_retained_original("mssql_worker_queue", worker_starvation::worker_starvation_basis(false));
    check_retained_original("mssql_shared_worker_queue", worker_starvation::worker_starvation_basis(true));
    check_retained_original("mssql_temporary_space", temporary_resources::temporary_resource_basis());

    for (name, wait) in [
        ("mssql_compiler_wait", investigations::compiler_admission::compiler_admission_investigation_fixture()),
        ("mssql_request_memory_wait", investigations::memory::request_memory_investigation_fixture()),
    ] {
        let focus = wait.intent.focus.activity_participant().unwrap();
        check_retained_original(name, (&wait.baseline_source, &wait.baseline_record, focus));
    }
    check_retained_original("mssql_page_wait_investigation", investigations::investigation_fixture().intent);

    let compiled = query_compilation_followup::query_compilation_followup_original();
    check_retained_original("mssql_compilation_history_question", question(compiled.focus, compiled.execution));
    let recovery = readable_secondary_recovery::readable_secondary_original(engine_ids::MSSQL);
    check_retained_original("mssql_secondary_recovery_question", question(recovery.focus, recovery.execution));
    let output = output_grant::output_grant_original();
    check_retained_original("mssql_output_grant_question", (output.source, output.focus, output.execution));
    let running = profile::current_execution_profile_fixture(profile::ExecutionProfileCase::Observed);
    check_retained_original("mssql_execution_profile_question", (running.basis_source, running.focus));
    let read_twice = TvpLoopCase::RepeatedAccess;
    let asked = relational::relational_input_question_fixture(read_twice);
    check_retained_original("mssql_relational_input_question", (asked.activity_source, asked.focus));
    let owner = scripted_plan_owner().await;
    let asked = relational::relational_input_question_fixture_for_owner(read_twice, &owner);
    check_retained_original("mssql_cached_plan_question", (owner, asked.focus));
}

/// The database that the scripted server of the adapter's tests has.
#[cfg(all(feature = "mssql", debug_assertions))]
async fn scripted_plan_owner() -> culprit_protocol::NativeReadContext {
    use culprit_mssql::row::Val;
    use culprit_mssql_provider::native_test_support::scripted;
    let database = scripted::replace(
        &scripted::database_context(3),
        &[
            ("observed_at", Val::Text("2020-01-01T12:00:03Z".into())),
            ("selected_database_id", Val::Int(7)),
            ("catalog_database_id", Val::Int(7)),
            ("updateability", Val::Text("READ_WRITE".into())),
        ],
    );
    scripted::cache::original_owner(scripted::instance_metadata(), scripted::instance_epoch(100), database).await
}

fn question(focus: SourceReadFocus, execution: SourceReadExecutionScope) -> CollectionSelection {
    CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) }
}

#[test]
fn front_door_inputs_match_native_builders() {
    let mut inputs = Corpus::default();
    named_cases(&mut inputs);
    single_inputs(&mut inputs);
    if update_requested() {
        inputs.write();
    }
    let recorded = recorded::read_originals();
    assert_eq!(recorded.keys().collect::<Vec<_>>(), inputs.0.keys().collect::<Vec<_>>());
    for (name, original) in inputs.0 {
        assert!(recorded[&name].get() == original.get(), "recorded front-door capture changed: {name}");
    }
}

/// The recorded rows are masked, so a placeholder stands where a value was.
fn put_a_value_back(saved: &mut Value, value: &str) {
    match saved {
        Value::String(text) if text.contains('?') => {
            *text = text.replace("'?'", &format!("'{value}'")).replace('?', value);
        }
        Value::Array(entries) => entries.iter_mut().for_each(|entry| put_a_value_back(entry, value)),
        Value::Object(fields) => {
            fields.values_mut().for_each(|field| put_a_value_back(field, value));
            // A row is refused at once if the digest of a text isn't that of the text.
            if let (Some(Value::String(text)), true) = (fields.get("text"), fields.contains_key("redaction_version")) {
                let digest = culprit_model::plan::digest(text.as_bytes());
                fields.insert("sha256".into(), digest.into());
            }
            let original = fields.get("payload").and_then(|payload| payload["text"].as_str());
            if let (Some(original), Some(Value::String(_))) = (original, fields.get("native_sha256")) {
                let digest = culprit_model::plan::digest(original.as_bytes());
                fields.insert("native_sha256".into(), digest.into());
            }
        }
        _ => {}
    }
}

/// The row as a server gave it, with `value` in place of everything that is masked.
fn holding(value: &str, record: &TelemetryRecord) -> TelemetryRecord {
    let mut saved = serde_json::to_value(record).unwrap();
    put_a_value_back(&mut saved, value);
    match serde_json::from_value(saved).unwrap() {
        // Its version is made of the text.
        TelemetryRecord::ObjectDefinition(row) => {
            TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(row.source, row.fact).unwrap())
        }
        row => row,
    }
}

/// If a value could change anything that a reader sees of a saved row, somebody could try values until one fits. A store
/// keeps the digest of an original, so that a change isn't missed. It's withheld from a reader without the originals.
#[test]
fn a_value_that_is_hidden_in_a_saved_row_never_changes_what_a_reader_sees_of_the_row() {
    let roster = culprit_portable_roster::builtin_roster();
    let captures = recorded::read_originals().into_iter().flat_map(|(name, saved)| {
        type Capture = (CollectionDescription, Vec<TelemetryRecord>);
        let captures: Vec<Capture> = serde_json::from_str::<Capture>(saved.get())
            .map(|capture| vec![capture])
            .or_else(|_| serde_json::from_str(saved.get()))
            .unwrap_or_default();
        captures.into_iter().map(move |capture| (name.clone(), capture))
    });
    let identity = CaptureIdentity { observation_id: "capture".into(), revision: None };
    let mut compared = HashMap::<TelemetryStream, usize>::new();
    for (name, (source, records)) in captures {
        let owner = roster.require(&source.target.engine()).unwrap();
        for record in records {
            let [first, second] = ["41", "42"].map(|value| holding(value, &record));
            if first == second {
                continue;
            }
            let stream = record.stream();
            let save = |record| ExportedRecord::new_in(&source, &identity, record, owner).unwrap();
            let (first, second) = (save(first), save(second));
            let shown = |row: &ExportedRecord| for_any_reader(|| serde_json::to_value(row)).unwrap();
            assert_eq!(shown(&first), shown(&second), "{name}: a reader sees which value a row of {stream:?} had");
            let has_an_original = serde_json::to_string(&first).unwrap().contains("\"native_sha256\":\"");
            let digests = [&first, &second].map(|row| row.payload_sha256().unwrap());
            assert!(digests[0] == digests[1] || has_an_original, "{name}: a row of {stream:?} is saved with a value");
            *compared.entry(stream).or_default() += 1;
        }
    }
    for stream in [
        TelemetryStream::ActivityObservations,
        TelemetryStream::QueryDefinitions,
        TelemetryStream::OperationalSamples,
        TelemetryStream::ObjectDefinitions,
    ] {
        assert!(compared.contains_key(&stream), "no recorded row of {stream:?} hides a value: {compared:?}");
    }
}

fn named_cases(inputs: &mut Corpus) {
    inputs.cases("backup_history_evidence", BackupHistoryCase::ALL, native::backup_history::backup_history_evidence);
    inputs.cases(
        "blocking_evidence",
        [
            BlockingCase::Matched,
            BlockingCase::UnverifiedOriginal,
            BlockingCase::IdleOwner,
            BlockingCase::PreparedOwner,
            BlockingCase::HiddenOwner,
        ],
        native::blocking::blocking_evidence,
    );
    inputs.cases("cdc_evidence", CdcCase::ALL, native::cdc::cdc_evidence);
    inputs.cases("change_feed_evidence", ChangeFeedCase::ALL, native::change_feed::change_feed_evidence);
    inputs.cases(
        "columnstore_rowgroup_evidence",
        ColumnstoreRowgroupCase::ALL,
        native::columnstore_rowgroups::columnstore_rowgroup_evidence,
    );
    inputs.cases(
        "database_properties_evidence",
        [DatabasePropertiesCase::Exact, DatabasePropertiesCase::NativePartial, DatabasePropertiesCase::Denied],
        native::database_properties::database_properties_evidence,
    );
    inputs.cases(
        "full_text_population_evidence",
        FullTextPopulationCase::ALL,
        native::full_text_populations::full_text_population_evidence,
    );
    inputs.cases("galera_evidence", GaleraCase::ALL, native::galera::galera_evidence);
    inputs.cases("grant_output_evidence", GrantOutputCase::ALL, native::grant_output::grant_output_evidence);
    inputs.cases(
        "group_replication_evidence",
        GroupReplicationCase::ALL,
        native::group_replication::group_replication_evidence,
    );
    inputs.cases(
        "index_configuration_evidence",
        [
            IndexConfigurationCase::Mixed,
            IndexConfigurationCase::Heap,
            IndexConfigurationCase::NativeNulls,
            IndexConfigurationCase::UnavailableColumn,
        ],
        native::index_configuration::index_configuration_evidence,
    );
    inputs.cases("indexed_views_evidence", IndexedViewsCase::ALL, native::indexed_views::indexed_views_evidence);
    inputs.cases(
        "instance_resource_cpu_evidence",
        ProcessCpuCase::ALL,
        native::mssql_instance_resources::instance_resource_cpu_evidence,
    );
    inputs.cases(
        "instance_resource_evidence",
        InstanceResourceCase::ALL,
        native::mssql_instance_resources::instance_resource_evidence,
    );
    inputs.cases(
        "process_cpu_interval_evidence",
        ProcessCpuIntervalCase::ALL,
        native::mssql_instance_resources::process_cpu_profile::process_cpu_interval_evidence,
    );
    inputs.cases(
        "instance_resource_scheduler_evidence",
        SchedulerCase::ALL,
        native::mssql_instance_resources::schedulers::instance_resource_scheduler_evidence,
    );
    inputs.cases("jobs_evidence", [JobsCase::Failed], native::jobs::jobs_evidence);
    inputs.cases("maintenance_blocking_evidence", [MaintenanceBlockingCase::Matched], |case| {
        let sample = native::maintenance_blocking::maintenance_blocking_evidence(case);
        MaintenanceBlockingFixture {
            maintenance_source: sample.maintenance_source,
            maintenance_rows: sample.maintenance_rows,
            blocking_source: sample.blocking_source,
            blocking_rows: sample.blocking_rows,
        }
    });
    inputs.cases(
        "managed_instance_resource_case",
        ManagedInstanceResourceCase::ALL,
        native::managed_instance_resources::managed_instance_resource_case,
    );
    inputs.cases(
        "memory_clerk_evidence",
        [MemoryClerkCase::SharedInstance],
        native::memory_clerks::memory_clerk_evidence,
    );
    inputs.cases(
        "metadata_queue_evidence",
        [MetadataQueueCase::Observed],
        native::metadata_queue::metadata_queue_evidence,
    );
    inputs.cases(
        "mssql_agent_jobs_evidence",
        [MssqlAgentJobsCase::Failed],
        native::mssql_agent_jobs::mssql_agent_jobs_evidence,
    );
    inputs.cases(
        "mssql_metadata_queue_evidence",
        [MssqlMetadataQueueCase::RunningHolder],
        native::mssql_metadata_queue::mssql_metadata_queue_evidence,
    );
    inputs.cases("mysql_events_evidence", [MysqlEventsCase::Enabled], native::mysql_events::mysql_events_evidence);
    inputs.cases(
        "metadata_lock_context_evidence",
        [MetadataLockContextCase::Mysql, MetadataLockContextCase::Mariadb, MetadataLockContextCase::Prefix],
        native::mysql_metadata_context::metadata_lock_context_evidence,
    );
    inputs.cases("numa_node_evidence", [NumaNodeCase::PartialMemory], native::numa_nodes::numa_node_evidence);
    inputs.cases("output_blocking_fixture", [OutputBlockingCaseFixture::Mssql], |case| {
        let sample = native::output_blocking::output_blocking_fixture(case);
        OutputBlockingFixture {
            original_source: sample.original_source,
            original: sample.original,
            episode: sample.episode,
            source: sample.source,
            records: sample.records,
        }
    });
    inputs.cases(
        "database_performance_counter_evidence",
        DatabasePerformanceCounterCase::ALL,
        native::performance_counters::database::database_performance_counter_evidence,
    );
    inputs.cases(
        "performance_counter_evidence",
        [PerformanceCounterCase::Exact, PerformanceCounterCase::NativePartial, PerformanceCounterCase::Denied],
        native::performance_counters::performance_counter_evidence,
    );
    inputs.cases(
        "resource_governor_counter_evidence",
        ResourceGovernorCounterCase::ALL,
        native::performance_counters::resource_governor::resource_governor_counter_evidence,
    );
    inputs.cases("pool_settings_evidence", PoolSettingsCase::ALL, native::pool_settings::pool_settings_evidence);
    inputs.cases(
        "query_cohort_evidence",
        [QueryCohortCase::PlanVariation],
        native::query_cohorts::query_cohort_evidence,
    );
    inputs.cases(
        "replication_evidence",
        [
            ReplicationCase::MySqlPurgedGtids,
            ReplicationCase::MssqlHyperscale,
            ReplicationCase::MssqlHyperscaleNulls,
            ReplicationCase::MssqlHyperscalePartial,
            ReplicationCase::MssqlHyperscaleUnavailable,
            ReplicationCase::MssqlAzureLocalState,
            ReplicationCase::MssqlAzureLocalNulls,
            ReplicationCase::MssqlAzureLocalUnavailable,
            ReplicationCase::MssqlAzureLocalAndTopology,
        ],
        native::replication::replication_evidence,
    );
    inputs.cases(
        "recent_client_evidence",
        RecentClientCase::ALL,
        native::session_census::recent::recent_client_evidence,
    );
    inputs.cases("session_census_evidence", SessionCensusCase::ALL, native::session_census::session_census_evidence);
    inputs.cases(
        "storage_evidence",
        [
            StorageCase::Exact,
            StorageCase::FileCensusPartial,
            StorageCase::FileCensusDenied,
            StorageCase::FileCensusLogDenied,
            StorageCase::FileCensusLarge,
        ],
        native::storage::storage_evidence,
    );
    inputs.cases(
        "suspect_page_history_evidence",
        SuspectPageHistoryCase::ALL,
        native::suspect_pages::suspect_page_history_evidence,
    );
    inputs.cases(
        "suspect_page_history_section",
        SuspectPageHistoryCase::ALL,
        native::suspect_pages::suspect_page_history_section,
    );
    inputs.cases(
        "table_full_text_evidence",
        [TableFullTextCase::Enabled],
        native::table_full_text::table_full_text_evidence,
    );
    inputs.cases("table_memory_evidence", TableMemoryCase::ALL, native::table_memory::table_memory_evidence);
    inputs.cases("table_temporal_evidence", TableTemporalCase::ALL, native::table_temporal::table_temporal_evidence);
    inputs.cases(
        "tempdb_metadata_memory_evidence",
        TempdbMetadataMemoryCase::ALL,
        native::tempdb_metadata_memory::tempdb_metadata_memory_evidence,
    );
    inputs.cases(
        "pool_wait_counter_evidence",
        PoolWaitCounterCase::ALL,
        native::wait_counters::pool_wait_counter_evidence,
    );
    inputs.cases("wait_counter_evidence", [WaitCounterCase::Exact], native::wait_counters::wait_counter_evidence);
}

fn single_inputs(inputs: &mut Corpus) {
    inputs.add("activity_original", native::activity::activity_evidence_cases().remove(0));
    inputs.add("blocking_evidence_cases", native::blocking::blocking_evidence_cases());
    inputs.add("blocking_evidence_with_backend_context", native::blocking::blocking_evidence_with_backend_context());
    inputs.add(
        "compilation_definition_evidence_cases",
        native::compilation_definitions::compilation_definition_evidence_cases()
            .into_iter()
            .filter(|case| matches!(case.name, "matched" | "native_large_count"))
            .map(|case| CompilationDefinitionCase {
                name: case.name.into(),
                current: case.current,
                definitions: case.definitions,
            })
            .collect::<Vec<_>>(),
    );
    inputs.add(
        "configured_log_rate_original",
        native::mssql_configured_log_rates::configured_log_rate_evidence_cases().remove(0),
    );
    inputs
        .add("connection_outcome_original", native::connection_outcomes::connection_outcome_evidence_cases().remove(0));
    inputs.add(
        "current_request_work_evidence_cases",
        native::current_request_work::current_request_work_evidence_cases(),
    );
    inputs.add(
        "mssql_current_work_evidence_cases",
        native::current_request_work::mssql::mssql_current_work_evidence_cases(),
    );
    inputs.add("derived_diagnosis_output", native::derived_diagnoses::derived_diagnosis_output(false, false));
    inputs.add("diagnostic_original", native::diagnostics::diagnostic_evidence_cases().remove(0));
    inputs.add(
        "hyperscale_log_component_evidence_cases",
        native::hyperscale_log_components::hyperscale_log_component_evidence_cases(),
    );
    inputs.add("focused_request_memory_evidence", native::investigations::memory::focused_request_memory_evidence());
    inputs.add("jobs_original", native::jobs::jobs_evidence_cases().remove(0));
    inputs.add(
        "maintenance_progress_original",
        native::maintenance_progress::maintenance_progress_evidence_cases().remove(0),
    );
    inputs.add("mysql_events_evidence_cases", native::mysql_events::mysql_events_evidence_cases());
    inputs.add("native_failure_evidence_cases", native::native_failures::native_failure_evidence_cases());
    inputs.add("object_definition_evidence_cases", native::object_definitions::object_definition_evidence_cases());
    inputs.add(
        "object_definition_retained_input_evidence",
        native::object_definitions::object_definition_retained_input_evidence(),
    );
    inputs.add("memory_failure_evidence", native::observations::memory_failure_evidence());
    inputs.add(
        "page_server_read_evidence_cases",
        native::page_server_reads::page_server_read_evidence_cases()
            .into_iter()
            .filter(|case| {
                matches!(
                    case.name,
                    "native_fragment"
                        | "empty"
                        | "columns_unavailable"
                        | "separate_fragments"
                        | "single_fragment_with_definitions"
                )
            })
            .map(|case| PageServerReadCase { name: case.name.into(), source: case.source, records: case.records })
            .collect::<Vec<_>>(),
    );
    inputs.add("page_wait_evidence_cases", native::page_waits::page_wait_evidence_cases());
    inputs.add("runtime_fragment_with_missing_mean", native::queries::query_runtime_fragment_evidence(true));
    inputs.add("query_wait_fragment_evidence", native::queries::query_wait_fragment_evidence());
    inputs.add("query_compilation_evidence", native::query_compilation_evidence());
    inputs.add("replication_original", native::replication::replication_evidence_cases().remove(0));
    inputs.add("request_memory_evidence_cases", native::request_memory::request_memory_evidence_cases());
    inputs.add("reservation_demand_evidence_cases", native::request_memory::reservation_demand_evidence_cases());
    inputs.add("session_memory_original", native::session_memory::session_memory_evidence_cases().remove(0));
    inputs.add("replica_activity_original", native::source_partitions::replica_activity_evidence_cases().remove(0));
    inputs.add("statement_outcome_original", native::statement_work::statement_outcome_evidence_cases().remove(0));
    inputs.add("statement_work_original", native::statement_work::statement_work_evidence_cases().remove(0));
    inputs.add("task_space_evidence_cases", native::task_space::task_space_evidence_cases());
    inputs.add(
        "recorded_spills",
        native::completed_spills::completed_spill_evidence_cases()
            .into_iter()
            .find(|case| case.name == "recorded_spills")
            .unwrap()
            .runtime,
    );
    inputs.add("one_node_original", native::yugabyte_nodes::one_node_original());
    inputs.add("native_source_overhead_read_metrics", native::source_overhead::native_source_overhead_read_metrics());
    let original = native::investigations::investigation_fixture();
    let receipt = original.intent.qualification.measured().expect("measured fixture").clone();
    inputs.add("qualification", (original.source, original.record.record, receipt));
}
