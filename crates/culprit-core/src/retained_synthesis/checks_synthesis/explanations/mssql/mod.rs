use super::{
    DiagnosticEpisode, DiagnosticReport, DiagnosticSignal, EngineFact, Explanation, LocalSnapshotReport,
    OriginalProjection, ResolvedEngine, Result, RetainedAccess, Roster, invalid, operational_point,
};
use crate::LocalCaptureAnalysisKind as Kind;
use crate::evidence::NativeProjection;
use crate::local_capture_analysis::MssqlCaptureAnalysis;
use crate::local_capture_analysis::MssqlSnapshotReport;
use crate::telemetry::MssqlDiagnosticSignal;
use crate::telemetry::NativeDataset;
use crate::telemetry::NativeDiagnosticReport;
use crate::telemetry::{
    ActivityObservation, CollectionDescription, ExecutionGrantObservation, ExportedRecord, PageWaitObservation,
    SourceObservation, TaskSpaceObservation,
};
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::locate_error;
use culprit_mssql::dataset::{DatasetRules, IncidentFamily};
use culprit_mssql::request_work::{compiler::report as compiler, memory, page_waits::report::incident};
use culprit_mssql_portable::reports::task_space::TaskSpaceReport;
use culprit_protocol::DiagnosticEvidenceRef;
use culprit_protocol::synthesis_output_budget::incident_queries::deduplicate;
pub(super) mod agent_steps;

pub fn request_memory(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    owner: ResolvedEngine,
    roster: &Roster,
) -> Result<Explanation> {
    let read = CapturedRows::<crate::Observation>::reconstruct(original)?;
    let point = operational_point(original, position)?;
    let LocalSnapshotReport::Mssql(MssqlSnapshotReport::RequestMemory(report)) =
        crate::retained_synthesis::operational_reports::explain_in(
            Kind::Mssql(MssqlCaptureAnalysis::RequestMemory),
            &read,
            owner,
            roster,
            &Default::default(),
        )?
    else {
        return Err(locate_error!(invalid()));
    };
    bind_grants(original, memory::incident::reservations(*report, &point.key, grant_rows(original)?)?)
}

pub(super) fn grant_rows(
    original: &dyn OriginalProjection<NativeProjection>,
) -> Result<Vec<(usize, &ExecutionGrantObservation)>> {
    original
        .records()
        .iter()
        .enumerate()
        .map(|(index, record)| {
            let point = record.row().record.operational().ok_or_else(|| locate_error!(invalid()))?;
            Ok((index, point.body.execution_grant().ok_or_else(|| locate_error!(invalid()))?))
        })
        .collect()
}

pub(super) fn bind_grants(
    original: &dyn OriginalProjection<NativeProjection>,
    incident: memory::incident::ReservationIncident<'_, ActivityObservation>,
) -> Result<Explanation> {
    let mut explanation = incident.try_map_queries(|(index, participant)| {
        super::super::causal_actors::mssql::bind_request(original, index, participant)
    })?;
    deduplicate(&mut explanation.candidates)?;
    deduplicate(&mut explanation.culprits)?;
    Ok(explanation)
}

pub fn compilation(original: &dyn OriginalProjection<NativeProjection>, position: usize) -> Result<Explanation> {
    let point = operational_point(original, position)?;
    let (outcome, observations) = CapturedRows::<crate::Observation>::verified_observations(original, &point.source)?;
    let context = original.source().snapshot_read_context()?;
    let report =
        compiler::from_observations(point.source.as_str(), Some(&context), observations.into_iter(), Some(&outcome))?;
    Ok(compiler::incident(report, &point.key))
}

fn page(original: &dyn OriginalProjection<NativeProjection>, position: usize) -> Result<Explanation> {
    let point = operational_point(original, position)?;
    let (outcome, observations) = CapturedRows::<crate::Observation>::verified_observations(original, &point.source)?;
    let rows = observations
        .into_iter()
        .map(|row| row.body.page_wait().ok_or_else(|| locate_error!(invalid())))
        .collect::<Result<Vec<_>>>()?;
    incident::waiter(&rows, &outcome, &point.key)
}

pub fn writers(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    owner: ResolvedEngine,
) -> Result<Explanation> {
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWritersScope { focus, .. })),
        ..
    } = &original.source().observation
    else {
        return Err(locate_error!(invalid()));
    };
    let point = operational_point(original, position)?;
    let (outcome, _) = CapturedRows::<crate::Observation>::verified_observations(original, &point.source)?;
    let context = original.source().snapshot_read_context()?;
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWriters(
        observation,
    ))) = &point.body
    else {
        return Err(locate_error!(invalid()));
    };
    let explanation = incident::writers(focus, &context, observation, &outcome, owner)?;
    super::super::causal_actors::mssql::bind(explanation, original, position)
}

pub fn holders(original: &dyn OriginalProjection<NativeProjection>, position: usize) -> Result<Explanation> {
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHoldersScope { focus, .. })),
        ..
    } = &original.source().observation
    else {
        return Err(locate_error!(invalid()));
    };
    let point = operational_point(original, position)?;
    let (outcome, _) = CapturedRows::<crate::Observation>::verified_observations(original, &point.source)?;
    let context = original.source().snapshot_read_context()?;
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHolders(
        observation,
    ))) = &point.body
    else {
        return Err(locate_error!(invalid()));
    };
    let explanation = incident::holders(focus, &context, observation, &outcome)?;
    super::super::causal_actors::mssql::bind(explanation, original, position)
}

/// The source owner selects a family. Bind only the locator carried by that family's native row.
pub(super) enum IncidentSample<'a> {
    TaskSpace(&'a TaskSpaceObservation),
    MemoryFailure(u32),
    NoExplanation,
}

impl NativeDataset {
    pub(super) fn incident_sample(self, point: Option<&crate::Observation>) -> Result<IncidentSample<'_>> {
        use crate::facts::MssqlFact;
        let Some(family) = self.mssql().and_then(DatasetRules::incident_family) else {
            return Ok(IncidentSample::NoExplanation);
        };
        let point = point.ok_or_else(|| locate_error!(invalid()))?;
        let Some(EngineFact::Mssql(fact)) = point.body.engine_fact() else {
            return Err(locate_error!(invalid()));
        };
        match (family, fact) {
            (IncidentFamily::TaskSpace, MssqlFact::TaskSpace(task)) => Ok(IncidentSample::TaskSpace(task)),
            (IncidentFamily::MemoryFailures, _) => fact
                .memory_failure_point()
                .map(|failure| IncidentSample::MemoryFailure(failure.position))
                .ok_or_else(|| locate_error!(invalid())),
            _ => Err(locate_error!(invalid())),
        }
    }
}

impl IncidentSample<'_> {
    pub(super) fn explain(
        self,
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
        access: RetainedAccess<'_>,
    ) -> Result<Explanation> {
        match self {
            Self::TaskSpace(task) => {
                let report = task_space_report(original, access)?;
                let incident = task.retained_incident(*report)?;
                super::super::causal_actors::mssql::bind(incident, original, position)
            }
            Self::MemoryFailure(failure) => {
                let report = crate::retained_synthesis::collected_resources::memory_failures_from_original(original)?;
                let point = culprit_checks::views::retained_failures::FailurePoint::without_context(failure);
                super::failure_observation(original, position, point, report)
            }
            Self::NoExplanation => Ok(Explanation::default()),
        }
    }
}

pub(super) fn task_space_report(
    original: &dyn OriginalProjection<NativeProjection>,
    access: RetainedAccess<'_>,
) -> Result<Box<TaskSpaceReport>> {
    let read = CapturedRows::<crate::Observation>::reconstruct(original)?;
    let LocalSnapshotReport::Mssql(MssqlSnapshotReport::TaskSpace(report)) =
        crate::retained_synthesis::operational_reports::explain_in(
            Kind::Mssql(MssqlCaptureAnalysis::TaskSpace),
            &read,
            access.owner(),
            access.roster(),
            &Default::default(),
        )?
    else {
        return Err(locate_error!(invalid()));
    };
    Ok(report)
}

// The selected page is independently authenticated and remains distinct from the focused report body.

fn page_observation(row: &ExportedRecord) -> Option<&PageWaitObservation> {
    row.record.operational()?.body.page_wait()
}

pub(crate) trait MssqlRetainedExplanation {
    fn focused_report(
        &self,
        report: &DiagnosticReport,
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
        owner: ResolvedEngine,
        roster: &Roster,
    ) -> Result<Explanation>;
}

impl MssqlRetainedExplanation for crate::facts::MssqlFact {
    fn focused_report(
        &self,
        report: &DiagnosticReport,
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
        owner: ResolvedEngine,
        roster: &Roster,
    ) -> Result<Explanation> {
        use crate::facts::MssqlFact;
        match (self, report) {
            (
                MssqlFact::FocusedRequestMemoryScope { .. },
                DiagnosticReport::Native(NativeDiagnosticReport::RequestMemory { .. }),
            ) => request_memory(original, position, owner, roster),
            (
                MssqlFact::FocusedCompilationAdmissionScope { .. },
                DiagnosticReport::Native(NativeDiagnosticReport::CompilationAdmission { .. }),
            ) => compilation(original, position),
            (
                MssqlFact::FocusedPageWaitScope { .. },
                DiagnosticReport::Native(NativeDiagnosticReport::PageWait { .. }),
            ) => page(original, position),
            (
                MssqlFact::PageWaitWritersScope { .. },
                DiagnosticReport::Native(NativeDiagnosticReport::PageWaitWriters { .. }),
            ) => writers(original, position, owner),
            (
                MssqlFact::PageTaskHoldersScope { .. },
                DiagnosticReport::Native(NativeDiagnosticReport::PageTaskHolders { .. }),
            ) => holders(original, position),
            _ => Err(locate_error!(invalid())),
        }
    }
}

impl DiagnosticEpisode {
    pub(in crate::retained_synthesis::checks_synthesis) fn contributes_original_page(
        &self,
        reference: &DiagnosticEvidenceRef,
        source: &CollectionDescription,
        row: &ExportedRecord,
        originals: &super::IncidentReferences<'_>,
    ) -> Result<Option<bool>> {
        let scope = &self.scope;
        if let DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait {
            page, key, statement_identity, task, ..
        }) = &self.signal
            && page.as_ref() == reference
        {
            return Ok(Some(
                source.target == scope.target
                    && source.partition == scope.partition
                    && page_observation(row).is_some_and(|point| {
                        crate::telemetry::page_wait_fits_source(point, source)
                            && &point.request.key == key
                            && point.statement_identity.as_ref() == Some(statement_identity)
                            && point.task_wait.as_ref() == Some(task.as_ref())
                    }),
            ));
        }
        if let Some(report) = &self.report
            && let DiagnosticReport::Native(NativeDiagnosticReport::PageWaitWriters { page, .. })
            | DiagnosticReport::Native(NativeDiagnosticReport::PageTaskHolders { page, .. }) = report
            && page.as_ref() == reference
        {
            let Some((original, position)) = originals.resolve(report.evidence())? else {
                return Ok(Some(false));
            };
            let report_source = original.source();
            if !report.matches_observation(self, report_source, original.records()[position].row()) {
                return Ok(Some(false));
            }
            let Some(point) = page_observation(row) else { return Ok(Some(false)) };
            use crate::facts::{EngineFact, MssqlFact};
            let SourceObservation::Snapshot { scope: Some(EngineFact::Mssql(fact)), .. } = &report_source.observation
            else {
                return Ok(Some(false));
            };
            return Ok(Some(match fact {
                MssqlFact::PageWaitWritersScope { focus, .. } => focus.matches_page(source, point, reference),
                MssqlFact::PageTaskHoldersScope { focus, .. } => focus.matches_page(source, point, reference),
                _ => false,
            }));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod dataset_tests {
    use super::{IncidentSample, NativeDataset};
    use crate::test_support::captures;
    use culprit_mssql_portable::capture::MssqlDataset;

    #[test]
    fn a_native_dataset_requires_its_own_observation_before_interpretation() {
        let task = captures::task_row();
        let memory = captures::memory_row();
        let task = task.operational().unwrap();
        let memory = memory.operational().unwrap();
        let task_dataset = NativeDataset::Mssql(MssqlDataset::TaskSpace);
        let memory_dataset = NativeDataset::Mssql(MssqlDataset::MemoryFailures);
        assert!(
            matches!(task_dataset.incident_sample(Some(task)), Ok(IncidentSample::TaskSpace(row)) if row.key().unwrap() == task.key)
        );
        assert!(matches!(memory_dataset.incident_sample(Some(memory)), Ok(IncidentSample::MemoryFailure(_))));
        assert!(task_dataset.incident_sample(Some(memory)).is_err());
        assert!(memory_dataset.incident_sample(Some(task)).is_err());
        assert!(task_dataset.incident_sample(None).is_err());
        assert!(memory_dataset.incident_sample(None).is_err());
        assert!(matches!(
            NativeDataset::Mssql(MssqlDataset::WaitCounters).incident_sample(None),
            Ok(IncidentSample::NoExplanation)
        ));
    }
}
