use crate::scan::CapturedScanEvidence as Evidence;
use crate::{LocalCaptureAnalysisKind as Kind, LocalCapturedAnalysis, MssqlCapturedAnalysis as Mssql, ScanAttachment};
use culprit_core::local_capture_analysis::MssqlCaptureAnalysis as Analysis;
use culprit_model::{ResolvedEngine, error::Result, error_detail::DeliveryProblem};

impl ScanAttachment {
    pub const DATABASE_PERFORMANCE_COUNTERS: Self =
        Self::new(Kind::Mssql(Analysis::PerformanceCounters), capture_scan_evidence);
    pub const TABLE_MEMORY: Self = Self::new(Kind::Mssql(Analysis::TableMemory), capture_scan_evidence);
    pub const FULL_TEXT_POPULATIONS: Self =
        Self::new(Kind::Mssql(Analysis::FullTextPopulations), capture_scan_evidence);
    pub const NUMA_NODES: Self = Self::new(Kind::Mssql(Analysis::InstanceResources), capture_scan_evidence);
    pub const CHANGE_DATA_CAPTURE: Self = Self::new(Kind::Mssql(Analysis::Cdc), capture_scan_evidence);
    pub const CHANGE_FEED: Self = Self::new(Kind::Mssql(Analysis::ChangeFeed), capture_scan_evidence);
    pub const MEMORY_CLERKS: Self = Self::new(Kind::Mssql(Analysis::MemoryClerks), capture_scan_evidence);
    pub const HYPERSCALE_LOG_COMPONENTS: Self =
        Self::new(Kind::Mssql(Analysis::HyperscaleLogComponents), capture_scan_evidence);
    pub const TEMPDB_METADATA_MEMORY: Self =
        Self::new(Kind::Mssql(Analysis::TempdbMetadataMemory), capture_scan_evidence);
    pub const POOL_SETTINGS: Self = Self::new(Kind::Mssql(Analysis::PoolSettings), capture_scan_evidence);
    pub const MANAGED_INSTANCE_RESOURCES: Self =
        Self::new(Kind::Mssql(Analysis::ManagedInstanceResources), capture_scan_evidence);
}

fn capture_scan_evidence(captured: LocalCapturedAnalysis, owner: ResolvedEngine) -> Result<Evidence> {
    use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;

    match captured {
        LocalCapturedAnalysis::Mssql(Mssql::ManagedInstanceResources(resources)) => {
            Evidence::managed_instance_resources(resources.into_read())
        }
        LocalCapturedAnalysis::Mssql(Mssql::MemoryClerks(clerks)) => Evidence::memory_clerks(clerks.into_read()),
        LocalCapturedAnalysis::Mssql(Mssql::HyperscaleLogComponents(components)) => {
            Evidence::hyperscale_log_components(components.into_read())
        }
        LocalCapturedAnalysis::Mssql(Mssql::PoolSettings(pool)) => Evidence::pool_settings(pool.into_read()),
        LocalCapturedAnalysis::Snapshot(snapshot) => match snapshot.report().kind() {
            Kind::Mssql(Analysis::PerformanceCounters) => {
                Evidence::database_performance_counters(snapshot.into_read(), owner)
            }
            Kind::Mssql(Analysis::TableMemory) => Evidence::table_memory(snapshot.into_read()),
            Kind::Mssql(Analysis::FullTextPopulations) => Evidence::full_text_populations(snapshot.into_read()),
            Kind::Mssql(Analysis::InstanceResources) => Evidence::numa_nodes(snapshot.into_read()),
            Kind::Mssql(Analysis::Cdc) => Evidence::change_capture(MssqlChangeCaptureFamily::Cdc, snapshot.into_read()),
            Kind::Mssql(Analysis::ChangeFeed) => {
                Evidence::change_capture(MssqlChangeCaptureFamily::ChangeFeed, snapshot.into_read())
            }
            Kind::Mssql(Analysis::TempdbMetadataMemory) => Evidence::tempdb_metadata_memory(snapshot.into_read()),
            _ => Err(DeliveryProblem::InvalidContract.error()),
        },
        _ => Err(DeliveryProblem::InvalidContract.error()),
    }
}
