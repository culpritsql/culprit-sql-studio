//! Resolve the analysis owner once. The outbox retains the operation and permit until projection has settled.
use super::*;
use culprit_model::{Engine, EngineId, Roster};
use culprit_native_collector::collector::outbox::{
    CompletedActivity, CompletedBlocking, CompletedDiagnostics, CompletedResourceSamples, InspectedCaptureManifest,
    QueryHistoryReadKind,
};

pub(super) struct CaptureProjection {
    analysis: LocalCaptureAnalysisKind,
    budget: CompletedCaptureBudget,
    roster: Arc<Roster>,
    owner: Option<Engine>,
    #[cfg(test)]
    boundary: Option<ProjectionBoundary>,
}

impl CaptureProjection {
    pub(super) fn new(
        reader: &OutboxCaptureReader,
        analysis: LocalCaptureAnalysisKind,
        route: Option<AdmittedCaptureRoute>,
    ) -> Self {
        let (roster, owner) = match route {
            Some(route) => (route.roster, Some(route.owner)),
            None => (reader.roster.clone(), None),
        };
        Self {
            analysis,
            budget: reader.budget,
            roster,
            owner,
            #[cfg(test)]
            boundary: reader.projection_boundary.clone(),
        }
    }

    pub(super) fn route_engine(&self) -> Option<EngineId> {
        self.owner.map(|owner| owner.id())
    }

    pub(super) async fn read(
        self,
        delivery: &OutboxDelivery,
        lookup: CaptureLookup<'_>,
        label: &str,
        operation: OperationHandle,
        permit: Arc<OwnedSemaphorePermit>,
    ) -> Result<LocalCapturedAnalysis> {
        let budget = self.budget;
        match self.analysis.read_plan() {
            LocalCaptureReadPlan::IncidentHistory => {
                delivery
                    .with_completed_diagnostics(lookup, budget, operation, permit, self.project(Self::incidents))
                    .await
            }
            LocalCaptureReadPlan::SourceOverhead => {
                delivery
                    .with_inspected_manifest(lookup, budget, operation, permit, self.metadata(label.to_owned()))
                    .await
            }
            LocalCaptureReadPlan::ResourceSamples => {
                delivery
                    .with_completed_resource_samples(lookup, budget, operation, permit, self.project(Self::resources))
                    .await
            }
            LocalCaptureReadPlan::Replication => {
                delivery
                    .with_completed_snapshot(
                        lookup,
                        SnapshotDataset::Replication,
                        budget,
                        operation,
                        permit,
                        self.project(Self::replication),
                    )
                    .await
            }
            plan @ (LocalCaptureReadPlan::QueryRuntime | LocalCaptureReadPlan::QueryWaits) => {
                let selection = if matches!(plan, LocalCaptureReadPlan::QueryRuntime) {
                    QueryHistoryReadKind::Runtime
                } else {
                    QueryHistoryReadKind::Waits
                };
                delivery
                    .with_completed_query_history(
                        lookup,
                        selection,
                        budget,
                        operation,
                        permit,
                        self.project(Self::history),
                    )
                    .await
            }
            LocalCaptureReadPlan::Snapshot(datasets) => {
                delivery
                    .with_completed_snapshots(lookup, datasets, budget, operation, permit, self.project(Self::snapshot))
                    .await
            }
            LocalCaptureReadPlan::Activity => {
                delivery.with_completed_activity(lookup, budget, operation, permit, self.project(Self::activity)).await
            }
            LocalCaptureReadPlan::Blocking => match self.owner {
                Some(owner) => {
                    delivery
                        .with_completed_blocking_in(
                            lookup,
                            budget,
                            operation,
                            permit,
                            owner,
                            self.project(Self::blocking),
                        )
                        .await
                }
                None => {
                    delivery
                        .with_completed_blocking(lookup, budget, operation, permit, self.project(Self::blocking))
                        .await
                }
            },
        }
    }

    fn project<T: 'static>(
        self,
        explain: impl FnOnce(&Self, T) -> Result<LocalCapturedAnalysis> + Send + 'static,
    ) -> impl FnOnce(T) -> Result<LocalCapturedAnalysis> + Send + 'static {
        move |capture| {
            let result = explain(&self, capture)?;
            #[cfg(test)]
            if let Some(boundary) = self.boundary {
                boundary()?;
            }
            Ok(result)
        }
    }

    pub(super) fn metadata(
        self,
        label: String,
    ) -> impl FnOnce(Option<InspectedCaptureManifest>) -> Result<LocalCapturedAnalysis> + Send + 'static {
        self.project(move |_, capture| {
            source_overhead::explain(label, capture).map(|read| LocalCapturedAnalysis::SourceOverhead(Box::new(read)))
        })
    }

    fn source_owner(&self, source: &CollectionDescription) -> Result<Engine> {
        let engine = source.target.engine();
        if let Some(owner) = self.owner {
            require_owner(&engine, &self.roster, Some(&owner.id()))?;
            Ok(owner)
        } else {
            self.roster.require(&engine)
        }
    }

    fn admit_records(&self, source: &CollectionDescription, records: &[ExportedRecord]) -> Result<Engine> {
        let owner = self.source_owner(source)?;
        culprit_evidence::original_projection::admit_records_in(source, records.iter(), &self.roster)?;
        Ok(owner)
    }

    fn incidents(&self, capture: CompletedDiagnostics) -> Result<LocalCapturedAnalysis> {
        if capture.records().len() != capture.row_ordinals().len() {
            return Err(invalid());
        }
        self.admit_records(capture.source(), capture.records())?;
        let rows = capture.records().iter().zip(capture.row_ordinals().iter().copied()).collect::<Vec<_>>();
        let report = crate::incident_history::from_original(capture.source(), capture.original(), &rows, true)?;
        Ok(LocalCapturedAnalysis::IncidentHistory(Box::new(LocalIncidentHistory {
            connection: capture.connection().into(),
            engine: capture.source().target.engine(),
            original: capture.original().clone(),
            report: Box::new(report),
            collected_from: capture.collected_from().into(),
            collected_until: capture.collected_until().into(),
            bytes_read: capture.bytes_read(),
        })))
    }

    fn resources(&self, capture: CompletedResourceSamples) -> Result<LocalCapturedAnalysis> {
        let LocalCaptureAnalysisKind::Engine(kind) = self.analysis else {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        };
        own_history::explain(kind, capture, &self.roster, self.route_engine().as_ref())
    }

    fn replication(&self, capture: CompletedSnapshot) -> Result<LocalCapturedAnalysis> {
        self.admit_records(capture.source(), capture.records())?;
        explain_replication(capture).map(|read| LocalCapturedAnalysis::Replication(Box::new(read)))
    }

    fn history(&self, capture: CompletedQueryHistory) -> Result<LocalCapturedAnalysis> {
        self.source_owner(capture.source())?;
        self.roster.admit_value(capture.source())?;
        explain_history(capture, self.analysis, &self.roster)
    }

    fn snapshot(&self, capture: CompletedSnapshot) -> Result<LocalCapturedAnalysis> {
        let owner = self.admit_records(capture.source(), capture.records())?;
        explain_snapshot(capture, self.analysis, owner, &self.roster)
    }

    fn activity(&self, capture: CompletedActivity) -> Result<LocalCapturedAnalysis> {
        self.admit_records(capture.source(), capture.records())?;
        let original = blocking::local_read(capture)?;
        let report = Box::new(culprit_core::analysis::session_census::explain_frame(&original.frame()?)?);
        Ok(LocalCapturedAnalysis::SessionCensus(Box::new(LocalSessionCensus { original, report })))
    }

    fn blocking(&self, capture: CompletedBlocking) -> Result<LocalCapturedAnalysis> {
        blocking::explain(capture, self.owner, &self.roster)
            .map(|report| LocalCapturedAnalysis::Blocking(Box::new(report)))
    }
}
