//! Only an explicitly installed Outbox owner can supply fresh local originals to the optional host capability.

use super::*;
use culprit_core::telemetry::*;
use culprit_model::{
    error::Result,
    error_detail::{CollectionStop, DeliveryProblem},
    limits::OperationHandle,
};
use culprit_native_collector::collector::outbox::{
    CaptureLookup, CaptureRoute, CompletedCaptureBudget, CompletedCaptureLookup, CompletedQueryHistory,
    CompletedSnapshot, Outbox, OutboxDelivery, ScopedCaptureLookup,
};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
mod blocking;
mod own_history;
mod own_query_history;
mod own_settings;
mod projection;
use projection::CaptureProjection;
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
            let binding = culprit_native_collector::collector::outbox::CaptureBinding {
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
    owner: culprit_model::Engine,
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
        let projection = CaptureProjection::new(self, analysis, admitted_route);
        let route_engine = projection.route_engine();
        let captured = if matches!(analysis.read_plan(), LocalCaptureReadPlan::SourceOverhead)
            && let LocalOutbox::Directory(directory) = &self.source
        {
            Outbox::with_inspected_manifest(
                directory,
                lookup,
                self.budget,
                operation,
                permit,
                projection.metadata(label.to_owned()),
            )
            .await?
        } else {
            match &self.source {
                LocalOutbox::Delivery(delivery) => {
                    projection.read(delivery, lookup, label, operation, permit.clone()).await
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
                    let result = projection.read(&delivery, lookup, label, operation, ownership.permit.clone()).await;
                    drop(delivery);
                    drop(ownership);
                    result
                }
            }?
        };
        captured.admit_in(&self.roster, route_engine.as_ref())?;
        Ok(captured)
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
                if capture_scope_denied(&error)
                    || culprit_native_collector::collector::outbox::is_capture_binding_mismatch(&error)
                {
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
            if capture_scope_denied(&error)
                || culprit_native_collector::collector::outbox::is_capture_binding_mismatch(&error)
            {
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

fn explain_wait_counters(capture: CompletedSnapshot) -> Result<LocalWaitCounters> {
    let rows = capture
        .records()
        .iter()
        .enumerate()
        .map(|(index, record)| {
            let TelemetryRecord::WaitCounter(row) = &record.record else { return Err(invalid()) };
            Ok((row.clone(), capture.reference(index)?))
        })
        .collect::<Result<Vec<_>>>()?;
    let (rows, references) = rows.into_iter().unzip();
    let engine = capture.source().target.engine();
    let read = Box::new(capture.source().wait_counters(rows, capture.is_read_complete())?);
    let report = Box::new(culprit_core::analysis::wait_counters::explain(&read, engine.clone())?);
    Ok(LocalWaitCounters {
        engine,
        read,
        report,
        references,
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

fn explain_history(
    capture: CompletedQueryHistory,
    analysis: LocalCaptureAnalysisKind,
    roster: &culprit_model::Roster,
) -> Result<LocalCapturedAnalysis> {
    match analysis {
        LocalCaptureAnalysisKind::Engine(kind) if kind.query_history().is_some() => {
            own_query_history::explain(kind, capture, roster)
        }
        _ => Err(DeliveryProblem::UnsupportedSchema.error()),
    }
}

fn explain_snapshot(
    capture: CompletedSnapshot,
    kind: LocalCaptureAnalysisKind,
    owner: culprit_model::Engine,
    roster: &culprit_model::Roster,
) -> Result<LocalCapturedAnalysis> {
    match kind {
        LocalCaptureAnalysisKind::Engine(own)
            if capture.source().observation.snapshot().is_some_and(|s| s.dataset == SnapshotDataset::Settings) =>
        {
            own_settings::explain(own, capture, owner, roster)
        }
        LocalCaptureAnalysisKind::WaitCounters => {
            explain_wait_counters(capture).map(|read| LocalCapturedAnalysis::WaitCounters(Box::new(read)))
        }
        LocalCaptureAnalysisKind::CatalogObjects | LocalCaptureAnalysisKind::CatalogMeasurements => {
            let section = culprit_core::retained_synthesis::collected_evidence::catalogs::catalog_section_in(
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
    owner: culprit_model::Engine,
    roster: &culprit_model::Roster,
) -> Result<LocalCapturedAnalysis> {
    let report =
        culprit_core::retained_synthesis::operational_reports::explain_in(kind, &original.read, owner, roster)?;
    Ok(LocalCapturedAnalysis::Snapshot(LocalSnapshotAnalysis { original, report }))
}
