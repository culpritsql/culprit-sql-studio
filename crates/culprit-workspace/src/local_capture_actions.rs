//! An explicitly installed local owner supplies originals without granting native collection rights.
use crate::{LocalCaptureReader, LocalCaptureRequest, LocalCapturedAnalysis, Workspace};
use culprit_model::{error::Result, error_detail::DeliveryProblem};
#[cfg(feature = "collector")]
use std::path::Path;
#[cfg(feature = "collector")]
use {crate::ScanAttachment, culprit_core::Report, culprit_model::snapshot_options::SnapshotOptions};

impl Workspace {
    /// A saved connection authorizes lookup, while the injected reader authenticates the capture's journal owner.
    /// The request's operation includes queueing and local verification; this facade creates no replacement owner.
    pub async fn analyze_local_capture(
        &self,
        connection: &crate::SelectedConnection<'_>,
        reader: &dyn LocalCaptureReader,
        request: LocalCaptureRequest<'_>,
    ) -> Result<LocalCapturedAnalysis> {
        let connections = self.connections();
        let selected = connection.route()?;
        if request.connection != selected.name
            || request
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
        let connections = self.connections();
        let connection = connections.select(alias)?;
        self.capture_local_scan_for(&connection, attachment)
    }

    pub fn capture_local_scan_for<'a>(
        &'a self,
        connection: &crate::SelectedConnection<'_>,
        attachment: ScanAttachment,
    ) -> Result<LocalCaptureScan<'a>> {
        Ok(LocalCaptureScan::on(self, connection.route()?, attachment))
    }
}

#[cfg(feature = "collector")]
impl<'a> LocalCaptureScan<'a> {
    pub(crate) fn on(
        workspace: &'a Workspace,
        route: crate::connection::SavedRoute,
        attachment: ScanAttachment,
    ) -> Self {
        Self { workspace, route, attachment }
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
            analysis: self.attachment.analysis(),
            operation,
        }
    }

    pub async fn attach(
        self,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: crate::LocalCaptureById,
        observation: crate::ProviderOperationObservation,
    ) -> Result<crate::ProviderCall<Box<Report>>> {
        observation.require_kind(culprit_protocol::provider_observation::ProviderReadKind::Scan)?;
        self.workspace.connections().require_current_route(&self.route)?;
        let evidence = self.attachment.authenticate(captured, self.workspace.roster(), &self.route)?;
        Box::pin(self.workspace.scan_observation_on(&self.route, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }
}
