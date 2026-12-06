//! Settled native originals from the common scan shared by every selected Query Store population.
use crate::{
    catalog::{database_properties::DatabasePropertiesRead, indexes::MssqlIndexedViewCatalog, projection::CatalogRows},
    memory_failures::MemoryFailureSnapshot,
    native_failures::extended_events::MssqlExtendedEventsSnapshot,
    operations::storage::OperationalScan,
    plan_cache::PlanCacheUse,
    workload_advice::TuningAdvice,
};

pub struct MssqlScanOriginals {
    pub cleanup: crate::cleanup::capture::ScanCleanup,
    pub catalog: CatalogRows,
    pub indexed_views: Option<Box<MssqlIndexedViewCatalog>>,
    pub database_properties: Option<Box<DatabasePropertiesRead>>,
    pub resources: Vec<crate::resources::database_history::Sample>,
    pub posture: Option<crate::catalog::database_properties::DatabasePosture>,
    pub storage: OperationalScan,
    pub page_waits: Option<crate::request_work::page_waits::NativePageWaitSnapshot>,
    pub jobs: Option<crate::agent_jobs::capture::AgentInventory>,
    pub compiler_gateways: Option<Vec<crate::request_work::compiler::GatewaySample>>,
    pub compilation: Option<crate::query_store::compilation::capture::CompilationRead>,
    pub task_space: Option<crate::request_work::task_space::NativeTaskSpaceSnapshot>,
    pub memory_failures: Option<MemoryFailureSnapshot>,
    pub extended_events: Option<MssqlExtendedEventsSnapshot>,
    pub pressure: Option<crate::resources::scan_pressure::PressureReadings>,
    pub plan_cache: Option<PlanCacheUse>,
    pub tuning: Option<TuningAdvice>,
}

use crate::scan_workload::Workload;
use culprit_model::{
    Coverage, Environment, NativeIdentity, Result, ServerInfo, SnapshotBaseFields, UtcInstant, waits::WaitStat,
    workload::RuntimePopulationCatalog,
};

/// Includes the full shared snapshot in the requested report and every retained population.
pub const MAX_POPULATION_SNAPSHOT_BYTES: usize = 128 * 1024 * 1024;

pub struct MssqlAcquisition {
    pub base: SnapshotBaseFields,
    pub originals: MssqlScanOriginals,
    pub followup_coverage: Vec<Coverage>,
    pub workloads: PopulationWorkloads,
}

pub struct PopulationWorkloads {
    pub requested: WorkloadRead,
    pub populations: Vec<(NativeIdentity, WorkloadRead)>,
    pub catalog: Option<RuntimePopulationCatalog>,
}

pub struct WorkloadRead {
    pub workload: Option<Workload>,
    pub waits: Vec<WaitStat>,
    pub coverage: Coverage,
}

pub fn serialized_size(value: &impl serde::Serialize, limit: usize) -> Result<usize> {
    use culprit_model::plan::{JsonSizeError, json_size};
    json_size(value, limit).map_err(|error| match error {
        JsonSizeError::LimitExceeded => culprit_protocol::CollectionStop::ByteLimit.error(),
        JsonSizeError::Serialization => crate::row::invalid_data(),
    })
}
pub fn database_fields(
    id: String,
    connection: String,
    environment: Environment,
    taken_at: UtcInstant,
    duration_ms: f64,
    server: ServerInfo,
) -> SnapshotBaseFields {
    SnapshotBaseFields {
        id,
        connection,
        environment,
        taken_at,
        duration_ms,
        server,
        identity: None,
        runtime_populations: None,
        workload: None,
        query_families: Vec::new(),
        tables: Vec::new(),
        indexes: Vec::new(),
        columns: Vec::new(),
        foreign_keys: Vec::new(),
        missing_indexes: Vec::new(),
        statistics: Vec::new(),
        constraints: Vec::new(),
        histograms: None,
        settings: Vec::new(),
        waits: Vec::new(),
        resources: Vec::new(),
        pressure: None,
        deadlocks: None,
        evictions_before: None,
        sizes_before: None,
        scan_request: None,
        notes: Vec::new(),
        sources: Vec::new(),
    }
}
