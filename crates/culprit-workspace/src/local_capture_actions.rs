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

    /// Attach the exact selected native runtime original after normal scan shutdown. It cannot replace the
    /// independently retained wait original or establish a relationship to current query IDs, members or values.
    pub async fn scan_with_captured_runtime_fragments(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: crate::LocalRuntimeFragments,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        if captured.connection() != name {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let evidence = crate::scan::CapturedScanEvidence::runtime_fragments(captured.into_read())?;
        Box::pin(self.scan_observation(name, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }

    /// Reinterpret one selected original history capture after ordinary scan shutdown. No current query/table,
    /// routing member or database name supplies a relationship to that independent historical population.
    pub async fn scan_with_captured_query_wait_fragments(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: crate::LocalQueryWaitFragments,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        if captured.connection() != name {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let evidence = crate::scan::CapturedScanEvidence::query_wait_fragments(captured.into_read())?;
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
        self.store.get(request.connection)?;
        let connection = request.connection.to_owned();
        let requested = request.analysis;
        let result = reader.analyze(request).await?;
        self.store.get(&connection)?;
        if result.kind() != requested {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Ok(result)
    }
}

mod mssql;

mod mysql;

/// The selected saved row owns both the trusted local lookup key and the later native scan.
#[cfg(feature = "collector")]
pub struct LocalCaptureScan<'a> {
    workspace: &'a Workspace,
    route: crate::connection::SavedRoute,
}

#[cfg(feature = "collector")]
impl Workspace {
    pub fn capture_local_scan(&self, alias: &str) -> Result<LocalCaptureScan<'_>> {
        let route = self.connection_service().saved_route(alias)?;
        Ok(LocalCaptureScan { workspace: self, route })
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
        let evidence = match captured.into_analysis() {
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
