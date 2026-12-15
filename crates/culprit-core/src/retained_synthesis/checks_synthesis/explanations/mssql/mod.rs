use super::{EngineFact, Explanation, ResolvedEngine, Result, RetainedAccess, Roster, invalid, operational_point};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::operational_reports::SingleSource;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::NativeDataset;
use crate::telemetry::NativeDiagnosticReport;
use crate::telemetry::{ActivityObservation, TaskSpaceObservation};
use culprit_evidence::original_projection::state::{CapturedRows, SnapshotEnvelope};
use culprit_model::locate_error;
use culprit_mssql::dataset::{DatasetRules, IncidentFamily};
use culprit_mssql::request_work::memory::receipts::RecordedGrant;
use culprit_mssql::request_work::page_waits::focus::PageFollowup;
use culprit_mssql::request_work::participant::RequestParticipant;
use culprit_mssql::request_work::{compiler::report as compiler, memory, page_waits::report::incident};
use culprit_mssql_portable::reports::task_space::TaskSpaceReport;
use culprit_protocol::NativeReadContext;
use culprit_protocol::synthesis_output_budget::incident_queries::deduplicate;
use culprit_protocol::{DiagnosticEvidenceRef, derived_diagnosis::explanation::IncidentExplanation};

pub fn request_memory(
    original: &NativeProjection<'_>,
    position: usize,
    owner: ResolvedEngine,
    roster: &Roster,
) -> Result<Explanation> {
    let description = original.source();
    let (_, coverage) = description.sole_source()?;
    let entries = CapturedRows::<crate::Observation>::verified_receipts(original)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let access = SingleSource::admit_original(original, owner, roster)?;
    let context = crate::telemetry::request_memory_acquisition_context(description)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let point = operational_point(original, position)?;
    memory::incident::reservations(
        &point.key,
        &context,
        coverage,
        original.is_read_complete(),
        &grant_rows(&entries)?,
        access,
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))
}

/// Keep each observation with its authenticated ordinal, including sparse data.
pub(super) fn grant_rows<'a>(
    entries: &'a [(DiagnosticEvidenceRef, &crate::Observation)],
) -> Result<Vec<RecordedGrant<'a, ActivityObservation>>> {
    entries
        .iter()
        .map(|(receipt, row)| Ok((receipt, row.body.execution_grant().ok_or_else(|| locate_error!(invalid()))?)))
        .collect()
}

fn bind_participants(
    incident: IncidentExplanation<RequestParticipant<'_, ActivityObservation>>,
    original: &NativeProjection<'_>,
    position: usize,
) -> Result<Explanation> {
    let reference = original.reference(position)?;
    let mut resolved: Explanation = incident.try_map_queries(|participant| participant.bind(&reference))?;
    deduplicate(&mut resolved.candidates)?;
    deduplicate(&mut resolved.culprits)?;
    Ok(resolved)
}

pub fn compilation(original: &NativeProjection<'_>, position: usize) -> Result<Explanation> {
    let point = operational_point(original, position)?;
    let (outcome, observations) = CapturedRows::<crate::Observation>::verified_observations(original, &point.source)?;
    let context = original.source().snapshot_read_context()?;
    let report =
        compiler::from_observations(point.source.as_str(), Some(&context), observations.into_iter(), Some(&outcome))?;
    Ok(compiler::incident(report, &point.key))
}

fn page(original: &NativeProjection<'_>, position: usize) -> Result<Explanation> {
    let point = operational_point(original, position)?;
    let (outcome, observations) = CapturedRows::<crate::Observation>::verified_observations(original, &point.source)?;
    let rows = observations
        .into_iter()
        .map(|row| row.body.page_wait().ok_or_else(|| locate_error!(invalid())))
        .collect::<Result<Vec<_>>>()?;
    incident::waiter(&rows, &outcome, &point.key)
}

/// A focused answer can only be the single authenticated row in the selected original.
fn page_followup<'a>(
    original: &'a NativeProjection<'a>,
    position: usize,
) -> Result<(NativeReadContext, PageFollowup<'a, ActivityObservation>, culprit_model::SourceOutcome)> {
    let source = original.source();
    let input = CapturedRows::<crate::Observation>::from_single_original(original)?;
    let point = input.focused_point(position)?;
    let (context, result) =
        source.page_followup(Some(point)).map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok((context, result, input.outcome()?))
}

pub fn writers(original: &NativeProjection<'_>, position: usize, owner: ResolvedEngine) -> Result<Explanation> {
    let (context, PageFollowup::Writers { focus, observation: Some(point) }, outcome) =
        page_followup(original, position)?
    else {
        return Err(locate_error!(invalid()));
    };
    let explanation = incident::writers(focus, &context, point, &outcome, owner)?;
    bind_participants(explanation, original, position)
}

pub fn holders(original: &NativeProjection<'_>, position: usize) -> Result<Explanation> {
    let (context, PageFollowup::Holders { focus, observation: Some(point) }, outcome) =
        page_followup(original, position)?
    else {
        return Err(locate_error!(invalid()));
    };
    let explanation = incident::holders(focus, &context, point, &outcome)?;
    bind_participants(explanation, original, position)
}

/// The source owner selects a family. Bind only the locator carried by that family's native row.
pub(crate) enum IncidentSample<'a> {
    TaskSpace(&'a TaskSpaceObservation),
    MemoryFailure(u32),
    NoExplanation,
}

struct MssqlAgentJobContext<'a>(culprit_mssql::synthesis::agent_steps::FailedSteps<'a>);

impl<'a> super::job_history::RetainedJobContext<'a> for MssqlAgentJobContext<'a> {
    fn annotate(&self, original: &'a NativeProjection<'a>, position: usize, answer: &mut Explanation) -> Result<()> {
        self.0.annotate(position, answer, |index| original.reference(index))
    }
}

pub(crate) fn retained_job_context<'a>(
    original: &'a NativeProjection<'a>,
) -> Option<Box<dyn super::job_history::RetainedJobContext<'a> + 'a>> {
    let rows = original
        .records()
        .iter()
        .enumerate()
        .filter_map(|(position, record)| Some((position, record.row().record.operational()?)));
    let steps = original.source().agent_original()?.failed_steps(original.is_read_complete(), rows)?;
    Some(Box::new(MssqlAgentJobContext(steps)))
}

pub(crate) fn incident_sample(
    dataset: NativeDataset,
    point: Option<&crate::Observation>,
) -> Result<IncidentSample<'_>> {
    use crate::facts::MssqlFact;
    let Some(family) = dataset.mssql().and_then(DatasetRules::incident_family) else {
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

pub(crate) fn explain_incident_dataset(
    dataset: NativeDataset,
    original: &NativeProjection<'_>,
    position: usize,
    access: RetainedAccess<'_>,
) -> Result<Explanation> {
    let point = original.records().get(position).and_then(|row| row.row().record.operational());
    incident_sample(dataset, point)?.explain(original, position, access)
}

impl IncidentSample<'_> {
    pub(super) fn explain(
        self,
        original: &NativeProjection<'_>,
        position: usize,
        access: RetainedAccess<'_>,
    ) -> Result<Explanation> {
        match self {
            Self::TaskSpace(task) => {
                let report = task_space_report(original, access)?;
                let incident = task.retained_incident(report)?;
                bind_participants(incident, original, position)
            }
            Self::MemoryFailure(failure) => {
                let report = crate::retained_synthesis::collected_resources::memory_failures_from_original(original)?;
                let point = culprit_checks::views::retained_failures::FailurePoint::without_context(failure);
                Ok(point.incident(report, original.reference(position)?))
            }
            Self::NoExplanation => Ok(Explanation::default()),
        }
    }
}

pub(super) fn task_space_report(
    original: &NativeProjection<'_>,
    access: RetainedAccess<'_>,
) -> Result<TaskSpaceReport> {
    SingleSource::original(original, access.owner(), access.roster())?.task_space()
}

impl super::SelectedReport<'_, '_> {
    /// The ancestry check has already bound the report, focus and observation together
    /// through the native report owner. Select only the required report reader here.
    pub(super) fn explain_native(
        &self,
        report: &NativeDiagnosticReport,
        engine: RetainedAccess<'_>,
    ) -> Result<Explanation> {
        let original = self.original;
        let position = self.position;
        match report {
            NativeDiagnosticReport::RequestMemory { .. } => {
                request_memory(original, position, engine.owner(), engine.roster())
            }
            NativeDiagnosticReport::CompilationAdmission { .. } => compilation(original, position),
            NativeDiagnosticReport::PageWait { .. } => page(original, position),
            NativeDiagnosticReport::PageWaitWriters { .. } => writers(original, position, engine.owner()),
            NativeDiagnosticReport::PageTaskHolders { .. } => holders(original, position),
        }
    }
}

#[cfg(test)]
mod dataset_tests {
    use super::{IncidentSample, NativeDataset, incident_sample};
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
            matches!(incident_sample(task_dataset, Some(task)), Ok(IncidentSample::TaskSpace(row)) if row.key().unwrap() == task.key)
        );
        assert!(matches!(incident_sample(memory_dataset, Some(memory)), Ok(IncidentSample::MemoryFailure(_))));
        assert!(incident_sample(task_dataset, Some(memory)).is_err());
        assert!(incident_sample(memory_dataset, Some(task)).is_err());
        assert!(incident_sample(task_dataset, None).is_err());
        assert!(incident_sample(memory_dataset, None).is_err());
        assert!(matches!(
            incident_sample(NativeDataset::Mssql(MssqlDataset::WaitCounters), None),
            Ok(IncidentSample::NoExplanation)
        ));
    }
}
