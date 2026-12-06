//! An explicitly installed local owner supplies originals without granting native collection rights.
use crate::{LocalCaptureReader, LocalCaptureRequest, LocalCapturedAnalysis, LocalMemoryClerks, Workspace};
use culprit_core::{Report, Result, SnapshotOptions, telemetry::DeliveryProblem};
use std::path::Path;

impl Workspace {
    /// Attach sealed sanitized history after normal scan settlement. No current database/member is borrowed.
    pub async fn scan_with_captured_source_overhead(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: crate::LocalSourceOverhead,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        if captured.connection() != name {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let evidence = crate::scan::CapturedScanEvidence::source_acquisition(captured.into_saved()?)?;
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

mod mssql;

mod mysql;

/// The original capture a scan may attach. A report-only analysis cannot enter this route.
#[cfg(feature = "collector")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanAttachment {
    SourceOverhead,
    NumaNodes,
    ChangeDataCapture,
    ChangeFeed,
    MemoryClerks,
    HyperscaleLogComponents,
    TempdbMetadataMemory,
    PoolSettings,
    ManagedInstanceResources,
}

#[cfg(feature = "collector")]
impl ScanAttachment {
    fn analysis(self) -> crate::LocalCaptureAnalysisKind {
        use culprit_core::local_capture_analysis::MssqlCaptureAnalysis;
        let native = match self {
            Self::SourceOverhead => return crate::LocalCaptureAnalysisKind::SourceOverhead,
            Self::NumaNodes => MssqlCaptureAnalysis::InstanceResources,
            Self::ChangeDataCapture => MssqlCaptureAnalysis::Cdc,
            Self::ChangeFeed => MssqlCaptureAnalysis::ChangeFeed,
            Self::MemoryClerks => MssqlCaptureAnalysis::MemoryClerks,
            Self::HyperscaleLogComponents => MssqlCaptureAnalysis::HyperscaleLogComponents,
            Self::TempdbMetadataMemory => MssqlCaptureAnalysis::TempdbMetadataMemory,
            Self::PoolSettings => MssqlCaptureAnalysis::PoolSettings,
            Self::ManagedInstanceResources => MssqlCaptureAnalysis::ManagedInstanceResources,
        };
        crate::LocalCaptureAnalysisKind::Mssql(native)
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
            analysis: self.attachment.analysis(),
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
        if analysis.kind() != self.attachment.analysis() {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let evidence = match analysis {
            LocalCapturedAnalysis::SourceOverhead(source) => {
                if source.original().is_none_or(|original| !original.is_saveable()) {
                    return Err(DeliveryProblem::InvalidContract.error());
                }
                crate::scan::CapturedScanEvidence::source_acquisition(source.into_saved()?)
            }
            native => mssql::capture_scan_evidence(native),
        }?;
        Box::pin(self.workspace.scan_observation_on(&self.route, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }
}
