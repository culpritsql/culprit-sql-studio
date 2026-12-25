use super::{
    DerivedIncidentQuery, DiagnosticEpisode, DiagnosticSignal, Engine, EngineFact, Explanation, Result, RetainedAccess,
    Roster, invalid, operational_point,
};
use crate::retained_synthesis::{operational_reports::SingleSource, remap_integrity};
use crate::telemetry::{
    ActivityObservation, EngineSignal, NativeDataset, NativeDiagnosticReport, TaskSpaceObservation,
};
use crate::{PageWaitActivityEvidence, evidence::NativeProjection};
use culprit_evidence::original_projection::state::{CapturedRows, SnapshotEnvelope};
use culprit_model::{engine_access::EngineAccess, locate_error};
use culprit_mssql::dataset::{DatasetRules, IncidentFamily};
use culprit_mssql::operations::compiler_receipts::CompilerInput;
use culprit_mssql::request_work::compiler::focus::CompilerEvidence;
use culprit_mssql::request_work::memory::receipts::RecordedGrant;
use culprit_mssql::request_work::page_waits::focus::PageFollowup;
use culprit_mssql::request_work::participant::RequestParticipant;
use culprit_mssql::request_work::{compiler::report as compiler, memory, page_waits::report::incident, unanswered};
use culprit_mssql::synthesis::agent_steps::FailedSteps;
use culprit_protocol::NativeReadContext;
use culprit_protocol::synthesis_output_budget::incident_queries::deduplicate;
use culprit_protocol::{DiagnosticEvidenceRef, StatementPayload, derived_diagnosis::explanation::IncidentExplanation};

pub fn request_memory(
    original: &NativeProjection<'_>,
    position: usize,
    owner: Engine,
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
    let mut explanation: Explanation = compiler::incident(report, &point.key);
    if let Some(CompilerInput::Waiter(waiter)) = point.compiler_sample()
        && waiter.request.recorded_text().1.is_available()
    {
        let reference = original.reference(position)?;
        explanation.candidates.push(DerivedIncidentQuery::from_qualified_request(&waiter.request, reference));
        if let Some(code) = &waiter.request.code {
            explanation.append_mechanism_message(culprit_checks::blocking::code_note(code));
        }
    }
    Ok(explanation)
}

fn page(selected: &super::SelectedReport<'_, '_>, owner: Engine) -> Result<Explanation> {
    let &super::SelectedReport { original, position, poll, .. } = selected;
    let point = operational_point(original, position)?;
    let (outcome, observations) = CapturedRows::<crate::Observation>::verified_observations(original, &point.source)?;
    let rows = observations
        .into_iter()
        .map(|row| row.body.page_wait().ok_or_else(|| locate_error!(invalid())))
        .collect::<Result<Vec<_>>>()?;
    let source = original.source();
    let activity = poll.map(super::activity::recorded).transpose()?;
    let frame = activity.as_ref().map(|activity| activity.frame()).transpose()?;
    let poll = frame.as_ref().map(|frame| PageWaitActivityEvidence::from_frame(source, frame));
    let report = crate::analysis::page_waits::explain(&rows, Some(&outcome), poll, EngineAccess::admitted(owner))?;
    Ok(incident::waiter(report, &point.key))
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

pub fn writers(original: &NativeProjection<'_>, position: usize, owner: Engine) -> Result<Explanation> {
    let (context, PageFollowup::Writers { focus, observation: Some(point) }, outcome) =
        page_followup(original, position)?
    else {
        return Err(locate_error!(invalid()));
    };
    bind_participants(incident::writers(focus, &context, point, &outcome, owner)?, original, position)
}

pub fn holders(original: &NativeProjection<'_>, position: usize) -> Result<Explanation> {
    let (context, PageFollowup::Holders { focus, observation: Some(point) }, outcome) =
        page_followup(original, position)?
    else {
        return Err(locate_error!(invalid()));
    };
    bind_participants(incident::holders(focus, &context, point, &outcome)?, original, position)
}

/// The source owner selects a family. Bind only the locator carried by that family's native row.
pub(crate) enum IncidentSample<'a> {
    TaskSpace(&'a TaskSpaceObservation),
    MemoryFailure(u32),
    NoExplanation,
}

impl<'a> crate::RetainedJobContext<'a> for FailedSteps<'a> {
    fn annotate(&self, original: &'a NativeProjection<'a>, position: usize, answer: &mut Explanation) -> Result<()> {
        self.annotate(position, answer, |index| original.reference(index))
    }
}

pub(crate) fn retained_job_context<'a>(
    original: &'a NativeProjection<'a>,
) -> Option<Box<dyn crate::RetainedJobContext<'a> + 'a>> {
    let rows = original
        .records()
        .iter()
        .enumerate()
        .filter_map(|(position, record)| Some((position, record.row().record.operational()?)));
    let steps = original.source().agent_original()?.failed_steps(original.is_read_complete(), rows)?;
    Some(Box::new(steps))
}

pub(crate) fn incident_sample(
    dataset: NativeDataset,
    point: Option<&crate::Observation>,
) -> Result<IncidentSample<'_>> {
    use crate::facts::MssqlFact;
    let Some(family) = dataset.mssql().and_then(DatasetRules::incident_family) else {
        return Ok(IncidentSample::NoExplanation);
    };
    let sample = match (family, point.and_then(|point| point.body.engine_fact())) {
        (IncidentFamily::TaskSpace, Some(EngineFact::Mssql(MssqlFact::TaskSpace(task)))) => {
            Some(IncidentSample::TaskSpace(task))
        }
        (IncidentFamily::MemoryFailures, Some(EngineFact::Mssql(fact))) => {
            fact.memory_failure_point().map(|failure| IncidentSample::MemoryFailure(failure.position))
        }
        _ => None,
    };
    sample.ok_or_else(|| locate_error!(invalid()))
}

impl IncidentSample<'_> {
    pub(crate) fn explain(
        self,
        original: &NativeProjection<'_>,
        position: usize,
        access: RetainedAccess<'_>,
    ) -> Result<Explanation> {
        match self {
            Self::TaskSpace(task) => {
                let report = SingleSource::original(original, access.owner(), access.roster())?.task_space()?;
                bind_participants(task.retained_incident(report)?, original, position)
            }
            Self::MemoryFailure(failure) => {
                let report = crate::retained_synthesis::collected_resources::memory_failures_from_original(original)?;
                let point = culprit_checks::views::retained_failures::FailurePoint::without_context(failure);
                point.incident(report, access.owner(), original.reference(position)?)
            }
            Self::NoExplanation => Ok(Explanation::default()),
        }
    }
}

impl super::IncidentExplanations<'_> {
    /// What the activity poll itself recorded about a request that no report has explained.
    pub(super) fn recorded_request(
        activity: &super::activity::Activity<'_>,
        request: &ActivityObservation,
        episode: &DiagnosticEpisode,
        answers: Option<&super::Answers>,
        owner: super::Engine,
    ) -> Result<Explanation> {
        let trouble = match &episode.signal {
            _ if owner.id() != culprit_mssql::ID => return Ok(Explanation::default()),
            DiagnosticSignal::Engine(EngineSignal::Mssql(signal)) => unanswered::Trouble::Wait(signal),
            shared => unanswered::Trouble::Condition(shared.request_condition()),
        };
        let frame = activity.frame()?;
        let place = crate::blocking::place_in(&frame, &request.key);
        unanswered::explain(trouble, episode.lifecycle, episode.issue.as_ref(), &frame, &place, request, answers)
    }
}

impl super::SelectedReport<'_, '_> {
    /// The ancestry check has already bound the report, focus and observation together
    /// through the native report owner. Select only the required report reader here.
    pub(super) fn explain_native(
        &self,
        report: &NativeDiagnosticReport,
        engine: RetainedAccess<'_>,
    ) -> Result<Explanation> {
        match report {
            NativeDiagnosticReport::RequestMemory { .. } => {
                request_memory(self.original, self.position, engine.owner(), engine.roster())
            }
            NativeDiagnosticReport::CompilationAdmission { .. } => compilation(self.original, self.position),
            NativeDiagnosticReport::PageWait { .. } => page(self, engine.owner()),
            NativeDiagnosticReport::PageWaitWriters { .. } => writers(self.original, self.position, engine.owner()),
            NativeDiagnosticReport::PageTaskHolders { .. } => holders(self.original, self.position),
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
