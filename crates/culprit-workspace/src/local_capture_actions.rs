//! An explicitly installed local owner supplies originals without granting native collection rights.
use crate::{LocalCaptureReader, LocalCaptureRequest, LocalCapturedAnalysis, Workspace};
use culprit_model::{error::Result, error_detail::DeliveryProblem};
#[cfg(feature = "collector")]
use std::path::Path;
#[cfg(feature = "collector")]
use {
    culprit_core::Report,
    culprit_model::{ResolvedEngine, snapshot_options::SnapshotOptions},
};

impl Workspace {
    /// A saved connection authorizes lookup, while the injected reader authenticates the capture's journal owner.
    /// The request's operation includes queueing and local verification; this facade creates no replacement owner.
    pub async fn analyze_local_capture(
        &self,
        reader: &dyn LocalCaptureReader,
        request: LocalCaptureRequest<'_>,
    ) -> Result<LocalCapturedAnalysis> {
        let connections = self.connections();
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
    evidence: fn(LocalCapturedAnalysis, ResolvedEngine) -> Result<crate::scan::CapturedScanEvidence>,
}

#[cfg(feature = "collector")]
impl ScanAttachment {
    pub(crate) const fn new(
        analysis: crate::LocalCaptureAnalysisKind,
        evidence: fn(LocalCapturedAnalysis, ResolvedEngine) -> Result<crate::scan::CapturedScanEvidence>,
    ) -> Self {
        Self { analysis, evidence }
    }

    pub fn analysis(self) -> crate::LocalCaptureAnalysisKind {
        self.analysis
    }

    pub const SOURCE_OVERHEAD: Self = Self::new(crate::LocalCaptureAnalysisKind::SourceOverhead, |captured, _| {
        let LocalCapturedAnalysis::SourceOverhead(source) = captured else {
            return Err(DeliveryProblem::InvalidContract.error());
        };
        Ok(crate::scan::CapturedScanEvidence::SourceAcquisition(source.into_original()?))
    });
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
    /// Select a saved generation before reading the journal. Pass [`LocalCaptureScan::request`] to an
    /// [`crate::OutboxLocalCaptureReader`], then pass the authenticated result to [`LocalCaptureScan::attach`].
    /// Standalone historical reads by id are for inspection only, even when the alias still matches.
    pub fn capture_local_scan(&self, alias: &str, attachment: ScanAttachment) -> Result<LocalCaptureScan<'_>> {
        let route = self.connections().saved_route(alias)?;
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
        operation: culprit_model::limits::OperationHandle,
    ) -> crate::LocalCaptureByIdRequest<'a> {
        crate::LocalCaptureByIdRequest {
            connection: self.label(),
            connection_id: self.saved_id(),
            generation: Some(&self.route.stored.generation),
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
        observation.require_kind(culprit_core::ProviderReadKind::Scan)?;
        self.workspace.connections().require_current_route(&self.route)?;
        let roster = self.workspace.roster();
        let owner = roster.require(&self.route.stored.engine)?;
        let analysis = captured.into_scan_analysis(roster, &self.route, self.attachment.analysis)?;
        let evidence = (self.attachment.evidence)(analysis, owner)?;
        Box::pin(self.workspace.scan_observation_on(&self.route, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }
}
