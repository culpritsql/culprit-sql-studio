//! An explicitly installed local owner supplies originals without granting native collection rights.
use crate::{LocalCaptureReader, LocalCaptureRequest, LocalCapturedAnalysis, LocalMemoryClerks, Workspace};
use culprit_core::{Report, Result, SnapshotOptions, telemetry::DeliveryProblem};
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
    fn captured_engine(&self) -> Option<culprit_core::EngineId> {
        match self {
            Self::SourceOverhead(captured) => captured.captured_engine().cloned(),
            Self::DatabasePerformanceCounters(captured)
            | Self::TableMemory(captured)
            | Self::FullTextPopulations(captured)
            | Self::TempdbMetadataMemory(captured)
            | Self::GroupReplication(captured)
            | Self::Galera(captured) => Some(captured.original().read().description.target.engine()),
            Self::HyperscaleLogComponents(captured) => Some(captured.original().read().description.target.engine()),
            Self::MemoryClerks(captured) => Some(captured.original().read().description.target.engine()),
        }
    }

    fn into_evidence(self, name: &str, roster: &culprit_core::Roster) -> Result<crate::scan::CapturedScanEvidence> {
        use crate::scan::CapturedScanEvidence as Evidence;
        use crate::scan::captured::{mssql, mysql};

        if let Some(engine) = self.captured_engine() {
            roster.require(&engine)?;
        }

        match self {
            Self::SourceOverhead(captured) => {
                if captured.connection() != name {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                Evidence::source_acquisition(captured.into_saved()?)
            }
            Self::DatabasePerformanceCounters(captured) => mssql::database_performance_counters(captured, name, roster),
            Self::HyperscaleLogComponents(captured) => {
                if captured.original().connection() != name {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                Evidence::hyperscale_log_components(captured.into_read())
            }
            Self::TableMemory(captured) => mssql::table_memory(captured, name),
            Self::FullTextPopulations(captured) => mssql::full_text_populations(captured, name),
            Self::TempdbMetadataMemory(captured) => mssql::tempdb_metadata_memory(captured, name),
            Self::MemoryClerks(captured) => {
                if captured.original().connection() != name {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                Evidence::memory_clerks(captured.into_read())
            }
            Self::GroupReplication(captured) => mysql::group_replication(captured, name),
            Self::Galera(captured) => mysql::galera(captured, name),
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
        let route = self.connection_service().saved_route(name)?;
        self.roster().require(&route.stored.engine)?;
        if let CapturedEvidenceInput::SourceOverhead(source) = &captured {
            #[cfg(feature = "collector")]
            {
                let binding = route.capture_binding();
                source.admit(
                    self.roster(),
                    Some(&route.stored.engine),
                    crate::local_captures::AdmitMode::Attach(&binding),
                )?;
            }
            #[cfg(not(feature = "collector"))]
            {
                source.admit(
                    self.roster(),
                    Some(&route.stored.engine),
                    crate::local_captures::AdmitMode::Attach(std::marker::PhantomData),
                )?;
            }
        }
        let captured_engine = captured.captured_engine();
        let evidence = captured.into_evidence(name, self.roster())?;
        observation.require_kind(culprit_core::ProviderReadKind::Scan)?;
        if let Some(engine) = &captured_engine
            && engine != &route.stored.engine
        {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Box::pin(self.scan_observation_on(&route, options, query_log, Some(evidence), observation))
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
        self.roster().require(&selected.stored.engine)?;
        let requested = request.analysis;
        let result = reader.analyze(request).await?;
        connections.require_current_route(&selected)?;
        if result.kind() != requested {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        result.admit_in(self.roster(), Some(&selected.stored.engine))?;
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
    pub(crate) const fn new(
        analysis: crate::LocalCaptureAnalysisKind,
        evidence: fn(LocalCapturedAnalysis) -> Result<crate::scan::CapturedScanEvidence>,
    ) -> Self {
        Self { analysis, evidence }
    }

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
        self.workspace.roster().require(&self.route.stored.engine)?;
        if captured.saved_id() != self.saved_id() {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let analysis = captured.into_analysis();
        if analysis.kind() != self.attachment.analysis {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        analysis.admit_for_scan(self.workspace.roster(), &self.route)?;
        let evidence = (self.attachment.evidence)(analysis)?;
        Box::pin(self.workspace.scan_observation_on(&self.route, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }
}
