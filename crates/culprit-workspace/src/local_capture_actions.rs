//! An explicitly installed local owner supplies originals without granting native collection rights.
use crate::{LocalCaptureReader, LocalCaptureRequest, LocalCapturedAnalysis, LocalMemoryClerks, Workspace};
use culprit_core::{
    Report, Result, SnapshotOptions,
    local_capture_analysis::{MssqlCaptureAnalysis, MysqlCaptureAnalysis},
    telemetry::DeliveryProblem,
};
use std::path::Path;

/// Typed captured local evidence attached after the ordinary native scan settles.
pub enum CapturedEvidenceInput {
    SourceOverhead(crate::LocalSourceOverhead),
    DatabasePerformanceCounters(crate::LocalSnapshotAnalysis),
    HyperscaleLogComponents(crate::LocalHyperscaleLogComponents),
    TableMemory(crate::LocalSnapshotAnalysis),
    FullTextPopulations(crate::LocalSnapshotAnalysis),
    TempdbMetadataMemory(crate::LocalSnapshotAnalysis),
    MemoryClerks(LocalMemoryClerks),
    GroupReplication(crate::LocalSnapshotAnalysis),
    Galera(crate::LocalSnapshotAnalysis),
}

impl CapturedEvidenceInput {
    fn into_evidence(self, name: &str, roster: &culprit_core::Roster) -> Result<crate::scan::CapturedScanEvidence> {
        use crate::LocalCaptureAnalysisKind as Kind;
        use crate::scan::CapturedScanEvidence as Evidence;

        match self {
            Self::SourceOverhead(captured) => {
                if captured.connection() != name {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                Evidence::source_acquisition(captured.into_saved()?)
            }
            Self::DatabasePerformanceCounters(captured) => {
                if captured.original().connection() != name
                    || captured.report().kind() != Kind::Mssql(MssqlCaptureAnalysis::PerformanceCounters)
                {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                let owner = roster.require(&captured.original().read().description.target.engine())?;
                Evidence::database_performance_counters(captured.into_read(), owner)
            }
            Self::HyperscaleLogComponents(captured) => {
                if captured.original().connection() != name {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                Evidence::hyperscale_log_components(captured.into_read())
            }
            Self::TableMemory(captured) => {
                if captured.original().connection() != name
                    || captured.report().kind() != Kind::Mssql(MssqlCaptureAnalysis::TableMemory)
                {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                Evidence::table_memory(captured.into_read())
            }
            Self::FullTextPopulations(captured) => {
                if captured.original().connection() != name
                    || captured.report().kind() != Kind::Mssql(MssqlCaptureAnalysis::FullTextPopulations)
                {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                Evidence::full_text_populations(captured.into_read())
            }
            Self::TempdbMetadataMemory(captured) => {
                if captured.original().connection() != name
                    || captured.report().kind() != Kind::Mssql(MssqlCaptureAnalysis::TempdbMetadataMemory)
                {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                Evidence::tempdb_metadata_memory(captured.into_read())
            }
            Self::MemoryClerks(captured) => {
                if captured.original().connection() != name {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                Evidence::memory_clerks(captured.into_read())
            }
            Self::GroupReplication(captured) => {
                if captured.original().connection() != name
                    || captured.report().kind() != Kind::Mysql(MysqlCaptureAnalysis::GroupReplication)
                {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                Evidence::group_replication(captured.into_read())
            }
            Self::Galera(captured) => {
                if captured.original().connection() != name
                    || captured.report().kind() != Kind::Mysql(MysqlCaptureAnalysis::Galera)
                {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                Evidence::galera(captured.into_read())
            }
        }
    }
}

impl Workspace {
    /// Attach one authenticated local capture after normal scan settlement. No current database, member,
    /// role, or clock is borrowed from the ordinary scan.
    pub async fn scan_with_captured_evidence(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: CapturedEvidenceInput,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        let evidence = captured.into_evidence(name, self.roster())?;
        Box::pin(self.scan_observation(name, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }

    /// A saved connection authorizes lookup, while the injected reader authenticates the capture's journal owner.
    /// The request's operation includes queueing and local verification; this facade creates no replacement owner.
    pub async fn analyze_local_capture(
        &self,
        reader: &dyn LocalCaptureReader,
        request: LocalCaptureRequest<'_>,
    ) -> Result<LocalCapturedAnalysis> {
        let connections = self.connection_service();
        let selected = connections.saved_route(request.connection)?;
        if request
            .route
            .as_ref()
            .is_some_and(|route| route.id != selected.stored.id || route.generation != selected.stored.generation)
        {
            return Err(crate::local_captures::denied_capture_scope(request.connection));
        }
        let requested = request.analysis;
        let result = reader.analyze(request).await?;
        connections.require_current_route(&selected)?;
        if result.kind() != requested {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Ok(result)
    }
}

/// The original capture a scan may attach. A report-only analysis cannot enter this route.
#[cfg(feature = "collector")]
#[derive(Clone, Copy, Debug)]
pub struct ScanAttachment {
    analysis: crate::LocalCaptureAnalysisKind,
    evidence: fn(LocalCapturedAnalysis) -> Result<crate::scan::CapturedScanEvidence>,
}

#[cfg(feature = "collector")]
impl ScanAttachment {
    pub fn analysis(self) -> crate::LocalCaptureAnalysisKind {
        self.analysis
    }

    pub const SOURCE_OVERHEAD: Self = Self {
        analysis: crate::LocalCaptureAnalysisKind::SourceOverhead,
        evidence: |captured| {
            let LocalCapturedAnalysis::SourceOverhead(source) = captured else {
                return Err(DeliveryProblem::InvalidContract.error());
            };
            if source.original().is_none_or(|original| !original.is_saveable()) {
                return Err(DeliveryProblem::InvalidContract.error());
            }
            crate::scan::CapturedScanEvidence::source_acquisition(source.into_saved()?)
        },
    };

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

/// The selected saved row owns both the trusted local lookup key and the later native scan.
#[cfg(feature = "collector")]
pub struct LocalCaptureScan<'a> {
    workspace: &'a Workspace,
    route: crate::connection::SavedRoute,
    attachment: ScanAttachment,
}

#[cfg(feature = "collector")]
impl Workspace {
    pub fn capture_local_scan(&self, alias: &str, attachment: ScanAttachment) -> Result<LocalCaptureScan<'_>> {
        let route = self.connection_service().saved_route(alias)?;
        Ok(LocalCaptureScan { workspace: self, route, attachment })
    }
}

#[cfg(feature = "collector")]
impl LocalCaptureScan<'_> {
    pub fn label(&self) -> &str {
        &self.route.name
    }

    pub fn saved_id(&self) -> &str {
        &self.route.stored.id
    }

    pub fn request<'a>(
        &'a self,
        observation_id: &'a str,
        operation: culprit_core::limits::OperationHandle,
    ) -> crate::LocalCaptureByIdRequest<'a> {
        crate::LocalCaptureByIdRequest {
            connection: self.label(),
            connection_id: self.saved_id(),
            observation_id,
            analysis: self.attachment.analysis,
            operation,
        }
    }

    pub async fn attach(
        self,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: crate::LocalCaptureById,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        self.workspace.connection_service().require_current_route(&self.route)?;
        if captured.saved_id() != self.saved_id() {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let analysis = captured.into_analysis();
        if analysis.kind() != self.attachment.analysis {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let evidence = (self.attachment.evidence)(analysis)?;
        Box::pin(self.workspace.scan_observation_on(&self.route, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }
}
