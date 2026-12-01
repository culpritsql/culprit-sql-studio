//! Only an explicitly installed Outbox owner can supply fresh local originals to the optional host capability.
use super::*;
use crate::collected_resources::{page_server_reads::original_rows, references::analysis_reference};
use culprit_checks::{
    page_server_reads::PageServerReadEvidence,
    query_store_definitions::{QueryStoreDefinitionEvidence, QueryStoreDefinitionRecord},
};
use culprit_collector::outbox::{
    CompletedCaptureBudget, CompletedCaptureLookup, CompletedQueryHistory, CompletedSnapshot, Outbox, OutboxDelivery,
};
use culprit_core::telemetry::*;
use std::{path::PathBuf, sync::Arc};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
mod blocking;
mod source_overhead;

enum LocalOutbox {
    Directory(PathBuf),
    Delivery(OutboxDelivery),
}

#[cfg(test)]
type ProjectionBoundary = Arc<dyn Fn() -> Result<()> + Send + Sync>;

/// Fixed startup-authorized local storage. No source configuration, credentials or warehouse adapter is opened.
pub struct OutboxCaptureReader {
    source: LocalOutbox,
    budget: CompletedCaptureBudget,
    readers: Arc<Semaphore>,
    #[cfg(test)]
    projection_boundary: Option<ProjectionBoundary>,
}

/// Last async ownership releases the directory lock before its share of the reader permit.
/// A started worker retains a second share until exclusive Files access has ended.
struct DirectoryOwnership {
    outbox: Outbox,
    permit: Arc<OwnedSemaphorePermit>,
}
impl OutboxCaptureReader {
    /// The directory is acquired only during an action. A separate active owner returns Locked; no read bypasses it.
    pub fn directory(directory: PathBuf, budget: CompletedCaptureBudget) -> Result<Self> {
        if directory.as_os_str().is_empty() {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Self::new(LocalOutbox::Directory(directory), budget)
    }

    /// A host that already owns collection can share the same serialized actor without a second filesystem owner.
    pub fn delivery(delivery: OutboxDelivery, budget: CompletedCaptureBudget) -> Result<Self> {
        Self::new(LocalOutbox::Delivery(delivery), budget)
    }

    fn new(source: LocalOutbox, budget: CompletedCaptureBudget) -> Result<Self> {
        Ok(Self {
            source,
            budget: budget.validate()?,
            readers: Arc::new(Semaphore::new(1)),
            #[cfg(test)]
            projection_boundary: None,
        })
    }

    async fn read(&self, request: LocalCaptureRequest<'_>) -> Result<LocalCapturedAnalysis> {
        check(&request.operation)?;
        let permit = tokio::time::timeout(request.operation.remaining(), self.readers.clone().acquire_owned())
            .await
            .map_err(|_| stopped(&request.operation))?
            .map_err(|_| DeliveryProblem::Storage.error())?;
        check(&request.operation)?;
        let permit = Arc::new(permit);
        if matches!(request.analysis.read_plan(), LocalCaptureReadPlan::SourceOverhead)
            && let LocalOutbox::Directory(directory) = &self.source
        {
            let lookup =
                CompletedCaptureLookup { connection: request.connection, observation_id: request.observation_id };
            return Outbox::with_inspected_manifest(
                directory,
                lookup,
                self.budget,
                request.operation,
                permit,
                self.metadata_projection(request.connection.into()),
            )
            .await;
        }
        match &self.source {
            LocalOutbox::Delivery(delivery) => self.project(delivery, request, permit.clone()).await,
            LocalOutbox::Directory(directory) => {
                let directory = directory.clone();
                let operation = request.operation.clone();
                let language = culprit_core::i18n::current();
                // The permit stays with started blocking work, including if its RPC caller is dropped.
                let (outbox, permit) = tokio::task::spawn_blocking(move || {
                    culprit_core::i18n::scope(&language.code, || {
                        check(&operation)?;
                        let outbox = Outbox::open(&directory)?;
                        check(&operation)?;
                        Ok::<_, culprit_core::Error>((outbox, permit))
                    })
                })
                .await
                .map_err(|_| DeliveryProblem::Storage.error())??;
                let ownership = DirectoryOwnership { outbox, permit };
                let delivery = ownership.outbox.delivery();
                let result = self.project(&delivery, request, ownership.permit.clone()).await;
                drop(delivery);
                drop(ownership);
                result
            }
        }
    }

    async fn project(
        &self,
        delivery: &OutboxDelivery,
        request: LocalCaptureRequest<'_>,
        permit: Arc<OwnedSemaphorePermit>,
    ) -> Result<LocalCapturedAnalysis> {
        #[cfg(test)]
        let boundary = self.projection_boundary.clone();
        let lookup = CompletedCaptureLookup { connection: request.connection, observation_id: request.observation_id };
        match request.analysis.read_plan() {
            LocalCaptureReadPlan::IncidentHistory => {
                delivery
                    .with_completed_diagnostics(lookup, self.budget, request.operation, permit, move |capture| {
                        if capture.records().len() != capture.row_ordinals().len() {
                            return Err(invalid());
                        }
                        let rows = capture
                            .records()
                            .iter()
                            .zip(capture.row_ordinals())
                            .map(|(row, ordinal)| (row, *ordinal))
                            .collect::<Vec<_>>();
                        let report =
                            crate::incident_history::from_original(capture.source(), capture.original(), &rows, true)?;
                        #[cfg(test)]
                        if let Some(boundary) = boundary {
                            boundary()?;
                        }
                        Ok(LocalCapturedAnalysis::IncidentHistory(Box::new(LocalIncidentHistory {
                            connection: capture.connection().into(),
                            original: capture.original().clone(),
                            report: Box::new(report),
                            collected_from: capture.collected_from().into(),
                            collected_until: capture.collected_until().into(),
                            bytes_read: capture.bytes_read(),
                        })))
                    })
                    .await
            }

            LocalCaptureReadPlan::SourceOverhead => {
                delivery
                    .with_inspected_manifest(
                        lookup,
                        self.budget,
                        request.operation,
                        permit,
                        self.metadata_projection(request.connection.into()),
                    )
                    .await
            }
            LocalCaptureReadPlan::ResourceSamples => {
                delivery
                    .with_completed_resource_samples(lookup, self.budget, request.operation, permit, move |capture| {
                        let result = mssql::resource_samples(request.analysis, capture);
                        #[cfg(test)]
                        if let Some(boundary) = boundary {
                            boundary()?;
                        }
                        result
                    })
                    .await
            }

            LocalCaptureReadPlan::Replication => {
                delivery
                    .with_completed_snapshot(
                        lookup,
                        SnapshotDataset::Replication,
                        self.budget,
                        request.operation,
                        permit,
                        move |capture| {
                            let result = explain_replication(capture)
                                .map(|read| LocalCapturedAnalysis::Replication(Box::new(read)));
                            #[cfg(test)]
                            if let Some(boundary) = boundary {
                                boundary()?;
                            }
                            result
                        },
                    )
                    .await
            }
            selection @ (LocalCaptureReadPlan::QueryRuntime | LocalCaptureReadPlan::QueryWaits) => {
                let selection = if matches!(selection, LocalCaptureReadPlan::QueryRuntime) {
                    culprit_collector::outbox::QueryHistoryReadKind::Runtime
                } else {
                    culprit_collector::outbox::QueryHistoryReadKind::Waits
                };
                let analysis = request.analysis;
                delivery
                    .with_completed_query_history(
                        lookup,
                        selection,
                        self.budget,
                        request.operation,
                        permit,
                        move |capture| {
                            let result = explain_history(capture, analysis);
                            #[cfg(test)]
                            if let Some(boundary) = boundary {
                                boundary()?;
                            }
                            result
                        },
                    )
                    .await
            }
            LocalCaptureReadPlan::Snapshot(datasets) => {
                delivery
                    .with_completed_snapshots(
                        lookup,
                        datasets,
                        self.budget,
                        request.operation,
                        permit,
                        move |capture| {
                            let result = explain_operational(capture, request.analysis);
                            #[cfg(test)]
                            if let Some(boundary) = boundary {
                                boundary()?;
                            }
                            result
                        },
                    )
                    .await
            }
            LocalCaptureReadPlan::Activity => {
                delivery
                    .with_completed_activity(lookup, self.budget, request.operation, permit, move |capture| {
                        let original = blocking::local_read(capture)?;
                        let report = Box::new(culprit_checks::session_census::explain_frame(&original.frame()?)?);
                        #[cfg(test)]
                        if let Some(boundary) = boundary {
                            boundary()?;
                        }
                        Ok(LocalCapturedAnalysis::SessionCensus(Box::new(LocalSessionCensus { original, report })))
                    })
                    .await
            }
            LocalCaptureReadPlan::Blocking => {
                delivery
                    .with_completed_blocking(lookup, self.budget, request.operation, permit, move |capture| {
                        let result = blocking::explain(capture)
                            .map(|analysis| LocalCapturedAnalysis::Blocking(Box::new(analysis)));
                        #[cfg(test)]
                        if let Some(boundary) = boundary {
                            boundary()?;
                        }
                        result
                    })
                    .await
            }
        }
    }
}
impl LocalCaptureReader for OutboxCaptureReader {
    fn timeout(&self) -> Duration {
        self.budget.timeout
    }
    fn analyze<'a>(&'a self, request: LocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
        Box::pin(self.read(request))
    }
}

fn explain_replication(capture: CompletedSnapshot) -> Result<LocalReplication> {
    let source = capture.source().clone();
    let rows = capture
        .records()
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let TelemetryRecord::Replication(point) = &row.record else { return Err(invalid()) };
            Ok((point.clone(), capture.reference(index)?))
        })
        .collect::<Result<Vec<_>>>()?;
    let report = crate::collected_resources::explain_replication_read(
        &source,
        rows.iter().map(|(row, _)| row.clone()).collect(),
        true,
    )?;
    Ok(LocalReplication {
        source,
        rows,
        report: Box::new(report),
        collected_from: capture.collected_from().into(),
        collected_until: capture.collected_until().into(),
        bytes_read: capture.bytes_read(),
    })
}

fn check(operation: &OperationHandle) -> Result<()> {
    if operation.is_cancelled() {
        return Err(CollectionStop::Cancelled.error());
    }
    if operation.remaining().is_zero() {
        return Err(CollectionStop::TimedOut.error());
    }
    Ok(())
}
fn stopped(operation: &OperationHandle) -> culprit_core::Error {
    if operation.is_cancelled() { CollectionStop::Cancelled.error() } else { CollectionStop::TimedOut.error() }
}
fn invalid() -> culprit_core::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;

fn explain_query_waits(capture: CompletedQueryHistory) -> Result<LocalQueryWaitFragments> {
    let connection = capture.connection().into();
    let bytes_read = capture.bytes_read();
    let read = Box::new(capture.into_fragment_read(TelemetryStream::QueryWaits)?);
    let report = Box::new(culprit_checks::query_wait_fragments::explain(&read)?);
    Ok(LocalQueryWaitFragments { connection, read, report, bytes_read })
}

fn explain_history(
    capture: CompletedQueryHistory,
    analysis: LocalCaptureAnalysisKind,
) -> Result<LocalCapturedAnalysis> {
    match analysis {
        LocalCaptureAnalysisKind::Mssql(kind) => mssql::history(capture, kind),
        LocalCaptureAnalysisKind::QueryWaitFragments => {
            explain_query_waits(capture).map(|value| LocalCapturedAnalysis::QueryWaitFragments(Box::new(value)))
        }
        LocalCaptureAnalysisKind::RuntimeFragments => {
            let connection = capture.connection().into();
            let bytes_read = capture.bytes_read();
            let read = Box::new(capture.into_fragment_read(TelemetryStream::QueryRuntime)?);
            let report = Box::new(culprit_checks::query_runtime_fragments::explain(&read)?);
            Ok(LocalCapturedAnalysis::RuntimeFragments(Box::new(LocalRuntimeFragments {
                connection,
                read,
                report,
                bytes_read,
            })))
        }
        _ => Err(DeliveryProblem::UnsupportedSchema.error()),
    }
}

mod mssql;

fn explain_operational(capture: CompletedSnapshot, kind: LocalCaptureAnalysisKind) -> Result<LocalCapturedAnalysis> {
    match kind {
        LocalCaptureAnalysisKind::Mssql(native) => mssql::snapshot(capture, native),
        _ => snapshot_report(kind, operational_original(capture)?),
    }
}
fn operational_original(capture: CompletedSnapshot) -> Result<LocalOperationalCapture> {
    let connection = capture.connection().into();
    let collected_from = capture.collected_from().into();
    let collected_until = capture.collected_until().into();
    let bytes_read = capture.bytes_read();
    Ok(LocalOperationalCapture {
        connection,
        read: Box::new(capture.into_operational_read()?),
        collected_from,
        collected_until,
        bytes_read,
    })
}
fn snapshot_report(kind: LocalCaptureAnalysisKind, original: LocalOperationalCapture) -> Result<LocalCapturedAnalysis> {
    let report = super::explain_operational_report(kind, original.read())?;
    Ok(LocalCapturedAnalysis::Snapshot(LocalSnapshotAnalysis { original, report }))
}
