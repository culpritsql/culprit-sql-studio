use crate::scan::CapturedScanEvidence as Evidence;
use crate::{LocalCaptureAnalysisKind as Kind, LocalSnapshotAnalysis};
#[cfg(feature = "collector")]
use crate::{LocalCapturedAnalysis, MssqlCapturedAnalysis as Mssql, ScanAttachment};
use culprit_core::{Result, local_capture_analysis::MssqlCaptureAnalysis as Analysis, telemetry::DeliveryProblem};

pub(crate) fn database_performance_counters(
    captured: LocalSnapshotAnalysis,
    name: &str,
    roster: &culprit_core::Roster,
) -> Result<Evidence> {
    if captured.original().connection() != name
        || captured.report().kind() != Kind::Mssql(Analysis::PerformanceCounters)
    {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    let owner = roster.require(&captured.original().read().description.target.engine())?;
    Evidence::database_performance_counters(captured.into_read(), owner)
}

pub(crate) fn table_memory(captured: LocalSnapshotAnalysis, name: &str) -> Result<Evidence> {
    if captured.original().connection() != name || captured.report().kind() != Kind::Mssql(Analysis::TableMemory) {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    Evidence::table_memory(captured.into_read())
}

pub(crate) fn full_text_populations(captured: LocalSnapshotAnalysis, name: &str) -> Result<Evidence> {
    if captured.original().connection() != name
        || captured.report().kind() != Kind::Mssql(Analysis::FullTextPopulations)
    {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    Evidence::full_text_populations(captured.into_read())
}

pub(crate) fn tempdb_metadata_memory(captured: LocalSnapshotAnalysis, name: &str) -> Result<Evidence> {
    if captured.original().connection() != name
        || captured.report().kind() != Kind::Mssql(Analysis::TempdbMetadataMemory)
    {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    Evidence::tempdb_metadata_memory(captured.into_read())
}

#[cfg(feature = "collector")]
impl ScanAttachment {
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

#[cfg(feature = "collector")]
fn capture_scan_evidence(captured: LocalCapturedAnalysis) -> Result<Evidence> {
    use culprit_core::telemetry::MssqlChangeCaptureFamily;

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
