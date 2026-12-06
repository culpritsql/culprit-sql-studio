use super::*;
use culprit_core::local_capture_analysis::MssqlCaptureAnalysis;

#[cfg(feature = "collector")]
impl super::ScanAttachment {
    pub const NUMA_NODES: Self = Self::original(MssqlCaptureAnalysis::InstanceResources);
    pub const CHANGE_DATA_CAPTURE: Self = Self::original(MssqlCaptureAnalysis::Cdc);
    pub const CHANGE_FEED: Self = Self::original(MssqlCaptureAnalysis::ChangeFeed);
    pub const MEMORY_CLERKS: Self = Self::original(MssqlCaptureAnalysis::MemoryClerks);
    pub const HYPERSCALE_LOG_COMPONENTS: Self = Self::original(MssqlCaptureAnalysis::HyperscaleLogComponents);
    pub const TEMPDB_METADATA_MEMORY: Self = Self::original(MssqlCaptureAnalysis::TempdbMetadataMemory);
    pub const POOL_SETTINGS: Self = Self::original(MssqlCaptureAnalysis::PoolSettings);
    pub const MANAGED_INSTANCE_RESOURCES: Self = Self::original(MssqlCaptureAnalysis::ManagedInstanceResources);

    const fn original(kind: MssqlCaptureAnalysis) -> Self {
        Self { analysis: crate::LocalCaptureAnalysisKind::Mssql(kind), evidence: capture_scan_evidence }
    }
}

#[cfg(feature = "collector")]
fn capture_scan_evidence(captured: LocalCapturedAnalysis) -> Result<crate::scan::CapturedScanEvidence> {
    use crate::MssqlCapturedAnalysis as Mssql;
    use crate::scan::CapturedScanEvidence as Evidence;
    use culprit_core::local_capture_analysis::MssqlCaptureAnalysis as Kind;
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
            crate::LocalCaptureAnalysisKind::Mssql(Kind::InstanceResources) => {
                Evidence::numa_nodes(snapshot.into_read())
            }
            crate::LocalCaptureAnalysisKind::Mssql(Kind::Cdc) => {
                Evidence::change_capture(MssqlChangeCaptureFamily::Cdc, snapshot.into_read())
            }
            crate::LocalCaptureAnalysisKind::Mssql(Kind::ChangeFeed) => {
                Evidence::change_capture(MssqlChangeCaptureFamily::ChangeFeed, snapshot.into_read())
            }
            crate::LocalCaptureAnalysisKind::Mssql(Kind::TempdbMetadataMemory) => {
                Evidence::tempdb_metadata_memory(snapshot.into_read())
            }
            _ => Err(DeliveryProblem::InvalidContract.error()),
        },
        _ => Err(DeliveryProblem::InvalidContract.error()),
    }
}

impl Workspace {
    /// Retain one authenticated selected-database original after the normal scan owner settles. Its native
    /// database, member, role and clocks remain historical; the current scan establishes none of them.
    pub async fn scan_with_captured_database_performance_counters(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: crate::LocalSnapshotAnalysis,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        if captured.original().connection() != name
            || captured.report().kind()
                != crate::LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::PerformanceCounters)
        {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let owner = self.roster().require(&captured.original().read().description.target.engine())?;
        let evidence = crate::scan::CapturedScanEvidence::database_performance_counters(captured.into_read(), owner)?;
        Box::pin(self.scan_observation(name, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }
    /// Attach the exact original database capture only after the ordinary native scan has settled.
    pub async fn scan_with_captured_hyperscale_log_components(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: crate::LocalHyperscaleLogComponents,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        if captured.original().connection() != name {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let evidence = crate::scan::CapturedScanEvidence::hyperscale_log_components(captured.into_read())?;
        Box::pin(self.scan_observation(name, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }
    /// Retain the original selected native table and acquisition interval after the normal scan owner ends.
    /// The saved connection authorizes lookup; no current table-name, database or member association is inferred.
    pub async fn scan_with_captured_table_memory(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: crate::LocalSnapshotAnalysis,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        if captured.original().connection() != name
            || captured.report().kind() != crate::LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::TableMemory)
        {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let evidence = crate::scan::CapturedScanEvidence::table_memory(captured.into_read())?;
        Box::pin(self.scan_observation(name, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }
    pub async fn scan_with_captured_full_text_populations(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: crate::LocalSnapshotAnalysis,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        if captured.original().connection() != name
            || captured.report().kind()
                != crate::LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::FullTextPopulations)
        {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let evidence = crate::scan::CapturedScanEvidence::full_text_populations(captured.into_read())?;
        Box::pin(self.scan_observation(name, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }
    /// Attach one original shared tempdb read after the normal scan owner ends. Current database identity and
    /// host clocks neither qualify nor relabel this historical shared instance/process observation.
    pub async fn scan_with_captured_tempdb_metadata_memory(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: crate::LocalSnapshotAnalysis,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        if captured.original().connection() != name
            || captured.report().kind()
                != crate::LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::TempdbMetadataMemory)
        {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let evidence = crate::scan::CapturedScanEvidence::tempdb_metadata_memory(captured.into_read())?;
        Box::pin(self.scan_observation(name, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }
    /// Consume one opaque authenticated result, retaining all original rows for normal persistence/reanalysis.
    /// Its shared-server scope and historical clocks remain independent of the scan's database and populations.
    pub async fn scan_with_captured_memory_clerks(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: LocalMemoryClerks,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        if captured.original().connection() != name {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let evidence = crate::scan::CapturedScanEvidence::memory_clerks(captured.into_read())?;
        Box::pin(self.scan_observation(name, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }
}
