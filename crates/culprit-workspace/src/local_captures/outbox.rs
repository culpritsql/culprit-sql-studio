//! Only an explicitly installed Outbox owner can supply fresh local originals to the optional host capability.

use super::*;
use crate::collected_resources::page_server_reads::original_rows;
use crate::collector::outbox::{
    CaptureLookup, CaptureRoute, CompletedCaptureBudget, CompletedCaptureLookup, CompletedQueryHistory,
    CompletedSnapshot, Outbox, OutboxDelivery, ScopedCaptureLookup,
};
use culprit_core::analysis::page_server_reads::PageServerReadEvidence;
use culprit_core::telemetry::*;
use culprit_model::{
    error::Result,
    error_detail::{CollectionStop, DeliveryProblem},
    limits::OperationHandle,
};
use culprit_protocol::TelemetryStream;
use culprit_protocol::captured_snapshot::history::definitions::{QueryDefinitionEvidence, ReferencedQueryDefinition};
use culprit_protocol::captured_snapshot::{CapturedReadRef, CapturedStreamRows};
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
    roster: Arc<culprit_model::Roster>,
    #[cfg(test)]
    projection_boundary: Option<ProjectionBoundary>,
}

/// Trusted local access by saved connection id. This type does not implement the agent reader interface.
pub struct OutboxLocalCaptureReader(OutboxCaptureReader);

impl OutboxLocalCaptureReader {
    pub fn directory(
        directory: PathBuf,
        budget: CompletedCaptureBudget,
        roster: Arc<culprit_model::Roster>,
    ) -> Result<Self> {
        OutboxCaptureReader::directory(directory, budget, roster).map(Self)
    }

    pub fn delivery(
        delivery: OutboxDelivery,
        budget: CompletedCaptureBudget,
        roster: Arc<culprit_model::Roster>,
    ) -> Result<Self> {
        OutboxCaptureReader::delivery(delivery, budget, roster).map(Self)
    }
}

impl LocalCaptureIdReader for OutboxLocalCaptureReader {
    fn timeout(&self) -> Duration {
        self.0.timeout()
    }

    fn analyze<'a>(&'a self, request: LocalCaptureByIdRequest<'a>) -> LocalCaptureIdTask<'a> {
        Box::pin(async move {
            // The journal and manifest verifier authorizes the same binding retained on the result.
            let binding = crate::collector::outbox::CaptureBinding {
                id: request.connection_id.into(),
                generation: request.generation.map(str::to_owned),
            };
            let lookup: CaptureLookup<'_> = match binding.generation.as_deref() {
                Some(generation) => ScopedCaptureLookup {
                    route: CaptureRoute { id: &binding.id, generation },
                    observation_id: request.observation_id,
                }
                .into(),
                None => {
                    CompletedCaptureLookup { connection_id: &binding.id, observation_id: request.observation_id }.into()
                }
            };
            let analysis = self.0.read(lookup, request.connection, request.analysis, request.operation, None).await?;
            Ok(LocalCaptureById { binding, analysis })
        })
    }
}

struct AdmittedCaptureRoute {
    roster: Arc<culprit_model::Roster>,
    owner: culprit_model::ResolvedEngine,
}

/// Last async ownership releases the directory lock before its share of the reader permit.
/// A started worker retains a second share until exclusive Files access has ended.
struct DirectoryOwnership {
    outbox: Outbox,
    permit: Arc<OwnedSemaphorePermit>,
}
impl OutboxCaptureReader {
    /// The directory is acquired only during an action. A separate active owner returns Locked; no read bypasses it.
    pub fn directory(
        directory: PathBuf,
        budget: CompletedCaptureBudget,
        roster: Arc<culprit_model::Roster>,
    ) -> Result<Self> {
        if directory.as_os_str().is_empty() {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Self::new(LocalOutbox::Directory(directory), budget, roster)
    }

    /// A host that already owns collection can share the same serialized actor without a second filesystem owner.
    pub fn delivery(
        delivery: OutboxDelivery,
        budget: CompletedCaptureBudget,
        roster: Arc<culprit_model::Roster>,
    ) -> Result<Self> {
        Self::new(LocalOutbox::Delivery(delivery), budget, roster)
    }

    fn new(source: LocalOutbox, budget: CompletedCaptureBudget, roster: Arc<culprit_model::Roster>) -> Result<Self> {
        Ok(Self {
            source,
            budget: budget.validate()?,
            readers: Arc::new(Semaphore::new(1)),
            roster,
            #[cfg(test)]
            projection_boundary: None,
        })
    }

    async fn read(
        &self,
        lookup: CaptureLookup<'_>,
        label: &str,
        analysis: LocalCaptureAnalysisKind,
        operation: culprit_model::limits::OperationHandle,
        admitted_route: Option<AdmittedCaptureRoute>,
    ) -> Result<LocalCapturedAnalysis> {
        check(&operation)?;
        let permit = tokio::time::timeout(operation.remaining(), self.readers.clone().acquire_owned())
            .await
            .map_err(|_| stopped(&operation))?
            .map_err(|_| DeliveryProblem::Storage.error())?;
        check(&operation)?;
        let permit = Arc::new(permit);
        let route_engine = admitted_route.as_ref().map(|route| route.owner.id());
        let captured = if matches!(analysis.read_plan(), LocalCaptureReadPlan::SourceOverhead)
            && let LocalOutbox::Directory(directory) = &self.source
        {
            Outbox::with_inspected_manifest(
                directory,
                lookup,
                self.budget,
                operation,
                permit,
                self.metadata_projection(label.to_owned()),
            )
            .await?
        } else {
            match &self.source {
                LocalOutbox::Delivery(delivery) => {
                    self.project(delivery, lookup, label, analysis, operation, permit.clone(), admitted_route).await
                }
                LocalOutbox::Directory(directory) => {
                    let directory = directory.clone();
                    let worker_operation = operation.clone();
                    let roster = self.roster.clone();
                    let language = culprit_model::i18n::current();
                    // The permit stays with started blocking work, including if its RPC caller is dropped.
                    let (outbox, permit) = tokio::task::spawn_blocking(move || {
                        culprit_model::i18n::scope(&language.code, || {
                            check(&worker_operation)?;
                            let outbox = Outbox::open(roster, &directory)?;
                            check(&worker_operation)?;
                            Ok::<_, culprit_model::error::Error>((outbox, permit))
                        })
                    })
                    .await
                    .map_err(|_| DeliveryProblem::Storage.error())??;
                    let ownership = DirectoryOwnership { outbox, permit };
                    let delivery = ownership.outbox.delivery();
                    let result = self
                        .project(
                            &delivery,
                            lookup,
                            label,
                            analysis,
                            operation,
                            ownership.permit.clone(),
                            admitted_route,
                        )
                        .await;
                    drop(delivery);
                    drop(ownership);
                    result
                }
            }?
        };
        captured.admit_in(&self.roster, route_engine.as_ref())?;
        Ok(captured)
    }

    #[allow(clippy::too_many_arguments)] // The collector owns and retains the reader permit.
    async fn project(
        &self,
        delivery: &OutboxDelivery,
        lookup: CaptureLookup<'_>,
        label: &str,
        analysis: LocalCaptureAnalysisKind,
        operation: culprit_model::limits::OperationHandle,
        permit: Arc<OwnedSemaphorePermit>,
        admitted_route: Option<AdmittedCaptureRoute>,
    ) -> Result<LocalCapturedAnalysis> {
        #[cfg(test)]
        let boundary = self.projection_boundary.clone();
        match analysis.read_plan() {
            LocalCaptureReadPlan::IncidentHistory => {
                let (roster, route_engine) = match &admitted_route {
                    Some(route) => (route.roster.clone(), Some(route.owner.id())),
                    None => (self.roster.clone(), None),
                };
                delivery
                    .with_completed_diagnostics(lookup, self.budget, operation, permit, move |capture| {
                        if capture.records().len() != capture.row_ordinals().len() {
                            return Err(invalid());
                        }
                        super::require_owner(&capture.source().target.engine(), &roster, route_engine.as_ref())?;
                        culprit_evidence::original_projection::admit_records_in(
                            capture.source(),
                            capture.records().iter(),
                            &roster,
                        )?;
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
                            engine: capture.source().target.engine(),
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
                        operation,
                        permit,
                        self.metadata_projection(label.to_owned()),
                    )
                    .await
            }
            LocalCaptureReadPlan::ResourceSamples => {
                let (roster, route_engine) = match &admitted_route {
                    Some(route) => (route.roster.clone(), Some(route.owner.id())),
                    None => (self.roster.clone(), None),
                };
                delivery
                    .with_completed_resource_samples(lookup, self.budget, operation, permit, move |capture| {
                        let result = mssql::resource_samples(analysis, capture, &roster, route_engine.as_ref());
                        #[cfg(test)]
                        if let Some(boundary) = boundary {
                            boundary()?;
                        }
                        result
                    })
                    .await
            }

            LocalCaptureReadPlan::Replication => {
                let (roster, route_engine) = match &admitted_route {
                    Some(route) => (route.roster.clone(), Some(route.owner.id())),
                    None => (self.roster.clone(), None),
                };
                delivery
                    .with_completed_snapshot(
                        lookup,
                        SnapshotDataset::Replication,
                        self.budget,
                        operation,
                        permit,
                        move |capture| {
                            super::require_owner(&capture.source().target.engine(), &roster, route_engine.as_ref())?;
                            culprit_evidence::original_projection::admit_records_in(
                                capture.source(),
                                capture.records().iter(),
                                &roster,
                            )?;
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
                let (roster, route_engine) = match &admitted_route {
                    Some(route) => (route.roster.clone(), Some(route.owner.id())),
                    None => (self.roster.clone(), None),
                };
                let selection = if matches!(selection, LocalCaptureReadPlan::QueryRuntime) {
                    crate::collector::outbox::QueryHistoryReadKind::Runtime
                } else {
                    crate::collector::outbox::QueryHistoryReadKind::Waits
                };
                delivery
                    .with_completed_query_history(lookup, selection, self.budget, operation, permit, move |capture| {
                        super::require_owner(&capture.source().target.engine(), &roster, route_engine.as_ref())?;
                        roster.admit_value(capture.source())?;
                        let result = explain_history(capture, analysis, &roster);
                        #[cfg(test)]
                        if let Some(boundary) = boundary {
                            boundary()?;
                        }
                        result
                    })
                    .await
            }
            LocalCaptureReadPlan::Snapshot(datasets) => {
                let (roster, admitted_owner) = match admitted_route {
                    Some(route) => (route.roster, Some(route.owner)),
                    None => (self.roster.clone(), None),
                };
                delivery
                    .with_completed_snapshots(lookup, datasets, self.budget, operation, permit, move |capture| {
                        let owner = match admitted_owner {
                            Some(owner) => {
                                super::require_owner(&capture.source().target.engine(), &roster, Some(&owner.id()))?;
                                owner
                            }
                            None => roster.require(&capture.source().target.engine())?,
                        };
                        culprit_evidence::original_projection::admit_records_in(
                            capture.source(),
                            capture.records().iter(),
                            &roster,
                        )?;
                        let result = explain_snapshot(capture, analysis, owner, &roster);
                        #[cfg(test)]
                        if let Some(boundary) = boundary {
                            boundary()?;
                        }
                        result
                    })
                    .await
            }
            LocalCaptureReadPlan::Activity => {
                let (roster, route_engine) = match &admitted_route {
                    Some(route) => (route.roster.clone(), Some(route.owner.id())),
                    None => (self.roster.clone(), None),
                };
                delivery
                    .with_completed_activity(lookup, self.budget, operation, permit, move |capture| {
                        super::require_owner(&capture.source().target.engine(), &roster, route_engine.as_ref())?;
                        culprit_evidence::original_projection::admit_records_in(
                            capture.source(),
                            capture.records().iter(),
                            &roster,
                        )?;
                        let original = blocking::local_read(capture)?;
                        let report =
                            Box::new(culprit_core::analysis::session_census::explain_frame(&original.frame()?)?);
                        #[cfg(test)]
                        if let Some(boundary) = boundary {
                            boundary()?;
                        }
                        Ok(LocalCapturedAnalysis::SessionCensus(Box::new(LocalSessionCensus { original, report })))
                    })
                    .await
            }
            LocalCaptureReadPlan::Blocking => {
                let roster = self.roster.clone();
                let blocking_owner = admitted_route.map(|route| route.owner);
                let project = move |capture| {
                    let result = blocking::explain(capture, blocking_owner, &roster)
                        .map(|analysis| LocalCapturedAnalysis::Blocking(Box::new(analysis)));
                    #[cfg(test)]
                    if let Some(boundary) = boundary {
                        boundary()?;
                    }
                    result
                };
                match blocking_owner {
                    Some(engine) => {
                        delivery
                            .with_completed_blocking_in(lookup, self.budget, operation, permit, engine, project)
                            .await
                    }
                    None => delivery.with_completed_blocking(lookup, self.budget, operation, permit, project).await,
                }
            }
        }
    }
}
impl LocalCaptureReader for OutboxCaptureReader {
    fn timeout(&self) -> Duration {
        self.budget.timeout
    }
    fn analyze<'a>(&'a self, request: LocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
        Box::pin(self.analyze_scoped(request, None))
    }

    fn analyze_authorized<'a>(&'a self, request: AuthorizedLocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
        Box::pin(async move { self.analyze_scoped(request.lookup(), Some(&request.authority)).await })
    }

    fn list_scoped_observation_ids<'a>(&'a self, scope: AuthorizedLocalCaptureScope) -> LocalCaptureIdsTask<'a> {
        Box::pin(async move {
            let route = CaptureRoute { id: &scope.authority.id, generation: &scope.authority.generation };
            let result = match &self.source {
                LocalOutbox::Directory(directory) => {
                    Outbox::list_scoped_observation_ids(
                        directory,
                        route,
                        scope.authority.check.clone(),
                        scope.operation,
                    )
                    .await
                }
                LocalOutbox::Delivery(delivery) => {
                    delivery.list_scoped_observation_ids(route, scope.authority.check.clone(), scope.operation).await
                }
            };
            result.map_err(|error| {
                if capture_scope_denied(&error) || crate::collector::outbox::is_capture_binding_mismatch(&error) {
                    denied_capture_scope(&scope.authority.alias)
                } else {
                    error
                }
            })
        })
    }
}

impl OutboxCaptureReader {
    async fn analyze_scoped(
        &self,
        request: LocalCaptureRequest<'_>,
        authority: Option<&CaptureReadAuthority>,
    ) -> Result<LocalCapturedAnalysis> {
        let route = request.route.ok_or_else(|| denied_capture_scope(request.connection))?;
        let mut lookup: CaptureLookup<'_> = ScopedCaptureLookup {
            route: CaptureRoute { id: route.id, generation: route.generation },
            observation_id: request.observation_id,
        }
        .into();
        let result = async {
            let admitted_route = if let Some(authority) = authority {
                lookup = lookup.with_authority(authority.check.clone());
                let preflight = lookup.clone();
                let focused = matches!(request.analysis.read_plan(), LocalCaptureReadPlan::Blocking);
                let operation = request.operation.clone();
                match &self.source {
                    LocalOutbox::Directory(directory) => {
                        Outbox::preflight_scoped_capture(directory, preflight, self.budget, operation, focused).await?
                    }
                    LocalOutbox::Delivery(delivery) => {
                        delivery.preflight_scoped_capture(preflight, self.budget, operation, focused).await?
                    }
                }
                let owner = authority.roster.require(&authority.engine)?;
                Some(AdmittedCaptureRoute { roster: authority.roster.clone(), owner })
            } else {
                None
            };
            self.read(lookup, request.connection, request.analysis, request.operation, admitted_route).await
        }
        .await;
        result.map_err(|error| {
            if capture_scope_denied(&error) || crate::collector::outbox::is_capture_binding_mismatch(&error) {
                denied_capture_scope(request.connection)
            } else {
                error
            }
        })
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
    let report = crate::collected_resources::explain_replication_read(&source, rows.iter().map(|(row, _)| row), true)?;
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
fn stopped(operation: &OperationHandle) -> culprit_model::error::Error {
    if operation.is_cancelled() { CollectionStop::Cancelled.error() } else { CollectionStop::TimedOut.error() }
}
fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;

fn fragment_read(capture: CompletedQueryHistory, stream: TelemetryStream) -> Result<CapturedQueryHistoryRead> {
    let source = capture.source().clone();
    let original = capture.capture().clone();
    let rows = capture
        .captured_rows(stream)
        .ok_or_else(|| culprit_model::locate_error!(DeliveryProblem::UnsupportedSchema.error()))?;
    let read = CapturedReadRef::new(
        &source,
        original.capture,
        original.manifest_sha256,
        vec![CapturedStreamRows { stream, rows }],
    )?;
    let reference_coverage = capture.reference_coverage().clone();
    let clocks = (capture.collected_from().into(), capture.collected_until().into());
    let rows = capture.into_rows().filter(|(row, _)| row.record.stream() == stream);
    CapturedQueryHistoryRead::from_exports(source, read, reference_coverage, clocks, rows.map(Ok), true)
}

fn explain_query_waits(
    capture: CompletedQueryHistory,
    roster: &culprit_model::Roster,
) -> Result<LocalQueryWaitFragments> {
    let connection = capture.connection().into();
    let bytes_read = capture.bytes_read();
    let read = Box::new(fragment_read(capture, TelemetryStream::QueryWaits)?);
    roster.admit_value(&read)?;
    let report = Box::new(culprit_core::analysis::query_wait_fragments::explain(&read)?);
    Ok(LocalQueryWaitFragments { connection, read, report, bytes_read })
}

fn explain_history(
    capture: CompletedQueryHistory,
    analysis: LocalCaptureAnalysisKind,
    roster: &culprit_model::Roster,
) -> Result<LocalCapturedAnalysis> {
    match analysis {
        LocalCaptureAnalysisKind::Mssql(kind) => mssql::history(capture, kind, roster),
        LocalCaptureAnalysisKind::QueryWaitFragments => {
            explain_query_waits(capture, roster).map(|value| LocalCapturedAnalysis::QueryWaitFragments(Box::new(value)))
        }
        LocalCaptureAnalysisKind::RuntimeFragments => {
            let connection = capture.connection().into();
            let bytes_read = capture.bytes_read();
            let read = Box::new(fragment_read(capture, TelemetryStream::QueryRuntime)?);
            roster.admit_value(&read)?;
            let report = Box::new(culprit_core::analysis::query_runtime_fragments::explain(&read)?);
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

fn explain_snapshot(
    capture: CompletedSnapshot,
    kind: LocalCaptureAnalysisKind,
    owner: culprit_model::ResolvedEngine,
    roster: &culprit_model::Roster,
) -> Result<LocalCapturedAnalysis> {
    match kind {
        LocalCaptureAnalysisKind::Mssql(native) => mssql::snapshot(capture, native, owner, roster),
        LocalCaptureAnalysisKind::CatalogObjects | LocalCaptureAnalysisKind::CatalogMeasurements => {
            let section = culprit_core::retained_synthesis::collected_evidence::native_operations::catalog_section_in(
                capture.source(),
                capture.records(),
                capture.is_read_complete(),
                roster,
                owner,
            )?
            .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
            Ok(LocalCapturedAnalysis::Catalog(Box::new(LocalCatalogAnalysis {
                kind,
                original: capture.capture().clone(),
                collected_from: capture.collected_from().into(),
                collected_until: capture.collected_until().into(),
                bytes_read: capture.bytes_read(),
                section,
            })))
        }
        _ => snapshot_report(kind, operational_original(capture)?, owner, roster),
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
fn snapshot_report(
    kind: LocalCaptureAnalysisKind,
    original: LocalOperationalCapture,
    owner: culprit_model::ResolvedEngine,
    roster: &culprit_model::Roster,
) -> Result<LocalCapturedAnalysis> {
    let report = culprit_core::retained_synthesis::operational_reports::explain_in(
        kind,
        original.read(),
        owner,
        roster,
        &Default::default(),
    )?;
    Ok(LocalCapturedAnalysis::Snapshot(LocalSnapshotAnalysis { original, report }))
}
