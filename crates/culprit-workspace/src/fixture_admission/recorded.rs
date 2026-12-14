//! Replay the exact originals admitted by the Workspace capture tests.
//! No provider, native builder or Knowledge dependency enters a client test binary here.
use super::cases::*;
use culprit_core::{
    DerivedDiagnosis,
    telemetry::{
        CollectionDescription, DiagnosticEpisode, ExportedRecord, ReadWorkMetrics, RecipeCostReceipt, TelemetryRecord,
    },
};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::value::RawValue;
use std::{collections::BTreeMap, fs::File, sync::LazyLock};

pub const CAPTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/front-door-captures.json.gz");
type Capture = (CollectionDescription, Vec<TelemetryRecord>);
type Originals = BTreeMap<String, Box<RawValue>>;

pub fn read_originals() -> Originals {
    let file = File::open(CAPTURES).expect("open recorded front-door captures");
    serde_json::from_reader(GzDecoder::new(file)).expect("read recorded front-door captures")
}

fn input<T: DeserializeOwned>(key: &str) -> T {
    static ORIGINALS: LazyLock<Originals> = LazyLock::new(read_originals);
    let value = ORIGINALS.get(key).unwrap_or_else(|| panic!("missing recorded capture {key}"));
    serde_json::from_str(value.get()).unwrap_or_else(|error| panic!("invalid recorded capture {key}: {error}"))
}

#[derive(Serialize, Deserialize)]
pub struct CompilationDefinitionCase {
    pub name: String,
    pub current: Capture,
    pub definitions: Option<Capture>,
}

#[derive(Serialize, Deserialize)]
pub struct PageServerReadCase {
    pub name: String,
    pub source: CollectionDescription,
    pub records: Vec<TelemetryRecord>,
}

#[derive(Serialize, Deserialize)]
pub struct MaintenanceBlockingFixture {
    pub maintenance_source: CollectionDescription,
    pub maintenance_rows: Vec<TelemetryRecord>,
    pub blocking_source: CollectionDescription,
    pub blocking_rows: Vec<TelemetryRecord>,
}

#[derive(Serialize, Deserialize)]
pub struct OutputBlockingFixture {
    pub original_source: CollectionDescription,
    pub original: ExportedRecord,
    pub episode: DiagnosticEpisode,
    pub source: CollectionDescription,
    pub records: Vec<TelemetryRecord>,
}

macro_rules! captures {
   ($($name:ident($case:ident) -> $output:ty),+ $(,)?) => {
        $(pub fn $name(case:$case) -> $output {
            input(&format!("{}-{case:?}",stringify!($name)))
        })+
    };
}

captures! {
    backup_history_evidence(BackupHistoryCase) -> Capture,
    blocking_evidence(BlockingCase) -> Capture,
    cdc_evidence(CdcCase) -> Capture,
    change_feed_evidence(ChangeFeedCase) -> Capture,
    columnstore_rowgroup_evidence(ColumnstoreRowgroupCase) -> Capture,
    database_properties_evidence(DatabasePropertiesCase) -> Capture,
    full_text_population_evidence(FullTextPopulationCase) -> Capture,
    galera_evidence(GaleraCase) -> Capture,
    grant_output_evidence(GrantOutputCase) -> Capture,
    group_replication_evidence(GroupReplicationCase) -> Capture,
    index_configuration_evidence(IndexConfigurationCase) -> Capture,
    indexed_views_evidence(IndexedViewsCase) -> Capture,
    instance_resource_cpu_evidence(ProcessCpuCase) -> Capture,
    instance_resource_evidence(InstanceResourceCase) -> Capture,
    process_cpu_interval_evidence(ProcessCpuIntervalCase) -> [Capture; 2],
    instance_resource_scheduler_evidence(SchedulerCase) -> Capture,
    jobs_evidence(JobsCase) -> Capture,
    maintenance_blocking_evidence(MaintenanceBlockingCase) -> MaintenanceBlockingFixture,
    managed_instance_resource_case(ManagedInstanceResourceCase) -> Capture,
    memory_clerk_evidence(MemoryClerkCase) -> Capture,
    metadata_queue_evidence(MetadataQueueCase) -> Capture,
    mssql_agent_jobs_evidence(MssqlAgentJobsCase) -> Capture,
    mssql_metadata_queue_evidence(MssqlMetadataQueueCase) -> Capture,
    mysql_events_evidence(MysqlEventsCase) -> Capture,
    metadata_lock_context_evidence(MetadataLockContextCase) -> Capture,
    numa_node_evidence(NumaNodeCase) -> Capture,
    output_blocking_fixture(OutputBlockingCaseFixture) -> OutputBlockingFixture,
    database_performance_counter_evidence(DatabasePerformanceCounterCase) -> Capture,
    performance_counter_evidence(PerformanceCounterCase) -> Capture,
    resource_governor_counter_evidence(ResourceGovernorCounterCase) -> Capture,
    pool_settings_evidence(PoolSettingsCase) -> Capture,
    query_cohort_evidence(QueryCohortCase) -> Capture,
    replication_evidence(ReplicationCase) -> Capture,
    recent_client_evidence(RecentClientCase) -> Capture,
    session_census_evidence(SessionCensusCase) -> Capture,
    storage_evidence(StorageCase) -> Capture,
    suspect_page_history_evidence(SuspectPageHistoryCase) -> Capture,
    suspect_page_history_section(SuspectPageHistoryCase) -> culprit_model::GenericSection,
    table_full_text_evidence(TableFullTextCase) -> Capture,
    table_memory_evidence(TableMemoryCase) -> Capture,
    table_temporal_evidence(TableTemporalCase) -> Capture,
    tempdb_metadata_memory_evidence(TempdbMetadataMemoryCase) -> Capture,
    pool_wait_counter_evidence(PoolWaitCounterCase) -> Capture,
    wait_counter_evidence(WaitCounterCase) -> Capture,
}
macro_rules! originals {
    ($($name:ident -> $output:ty),+ $(,)?) => {
        $(pub fn $name() -> $output {
            input(stringify!($name))
        })+
    };
}
originals! {
    activity_original -> Capture,
    blocking_evidence_cases -> Vec<Capture>,
    blocking_evidence_with_backend_context -> Capture,
    compilation_definition_evidence_cases -> Vec<CompilationDefinitionCase>,
    configured_log_rate_original -> Capture,
    connection_outcome_original -> Capture,
    current_request_work_evidence_cases -> Vec<Capture>,
    mssql_current_work_evidence_cases -> Vec<Capture>,
    derived_diagnosis_output -> (CollectionDescription, DerivedDiagnosis),
    diagnostic_original -> Capture,
    hyperscale_log_component_evidence_cases -> Vec<Capture>,
    focused_request_memory_evidence -> Capture,
    jobs_original -> Capture,
    maintenance_progress_original -> Capture,
    mysql_events_evidence_cases -> Vec<Capture>,
    native_failure_evidence_cases -> Vec<Capture>,
    object_definition_evidence_cases -> Vec<Capture>,
    object_definition_retained_input_evidence -> Capture,
    memory_failure_evidence -> Capture,
    page_server_read_evidence_cases -> Vec<PageServerReadCase>,
    page_wait_evidence_cases -> Vec<Capture>,
    runtime_fragment_with_missing_mean -> Capture,
    query_wait_fragment_evidence -> Capture,
    saved_query_fragments -> (Capture, Capture),
    query_compilation_evidence -> Capture,
    replication_original -> Capture,
    request_memory_evidence_cases -> Vec<Capture>,
    reservation_demand_evidence_cases -> Vec<Capture>,
    session_memory_original -> Capture,
    replica_activity_original -> Capture,
    statement_outcome_original -> Capture,
    statement_work_original -> Capture,
    task_space_evidence_cases -> Vec<Capture>,
    recorded_spills -> Capture,
    native_source_overhead_read_metrics -> ReadWorkMetrics,
    qualification -> (CollectionDescription,TelemetryRecord,RecipeCostReceipt),
}

/// A checked scan retains the same-owner original as evidence while marking its Jobs interpretation unavailable.
pub fn saved_waits_with_unavailable_jobs() -> culprit_core::Report {
    let recorded: culprit_core::Report =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/pg-demo.report.json")))
            .unwrap();
    let mut snapshot = recorded.snapshot;
    let (source, records) = jobs_evidence(JobsCase::Failed);
    let observations = records
        .into_iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { panic!("native Jobs observation") };
            row
        })
        .collect();
    let read = culprit_core::facts::EngineFact::jobs_from_source(&source, observations, true).unwrap();
    assert!(read.is_valid_jobs_read());
    snapshot.set_jobs_fact(Some(read)).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
    assert!(report.sections.job_history().is_none());
    assert_eq!(report.sections.jobs().unwrap().header.status, culprit_model::SectionStatus::Unavailable);
    assert!(report.snapshot.waits.iter().any(|wait| wait.wait_ms.is_some_and(|ms| ms > 0.0)));
    report
}
