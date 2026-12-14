//! Existing native interpreters own qualification and wording; this adapter only selects their exact original.
use crate::evidence::NativeProjection;
use crate::facts::EngineFact;
use crate::retained_synthesis::{activity, operational_reports::SingleSource};
use crate::telemetry::{NativeDiagnosticReport, ProviderIncident};
use culprit_checks::views::retained_failures::FailurePoint;
use culprit_protocol::DeadlockEvent;
use culprit_protocol::synthesis_output_budget::incident_queries::deduplicate;

mod job_history;
pub mod mssql;
use super::IncidentReferences;
use super::{
    DerivedCaller, DerivedIncidentQuery, DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticReport,
    DiagnosticSignal, ResolvedEngine, Result, RetainedAccess, Roster, SnapshotDataset, TelemetryRecord, invalid,
};
use crate::retained_synthesis::collected_evidence::native_operations::{OperationalProjection, declared_meaning};
use culprit_evidence::original_projection::{OriginalProjection, admit_originals_in};
use culprit_model::locate_error;
use culprit_model::plan::DefinitionPayload;
use culprit_protocol::DiagnosticLifecycle;

/// The host supplies the query identity union used by the registered engine interpreters.
pub type Explanation = culprit_protocol::derived_diagnosis::explanation::IncidentExplanation<DerivedIncidentQuery>;

pub mod commit_pipeline;
pub(super) mod source_answers;
#[cfg(test)]
mod tests;

pub struct IncidentExplanations<'a> {
    pub(super) originals: IncidentReferences<'a>,
    jobs: job_history::JobHistory<'a>,
    #[cfg(test)]
    explanation_started: std::sync::OnceLock<()>,
}

struct SelectedReport<'a, 'r> {
    input: ReportInput<'a, 'r>,
    original: &'a dyn OriginalProjection<NativeProjection>,
    position: usize,
}

/// Only a selected input crosses roster admission. Native interpretation cannot
/// accidentally switch to a different dataset or reselect another row afterwards.
enum ReportInput<'a, 'r> {
    Blocking(activity::Activity<'a>),
    CurrentRequest,
    Native(&'r NativeDiagnosticReport),
    Provider(&'r ProviderIncident),
    Original(OriginalObservation<'a>),
}

enum OriginalObservation<'a> {
    Deadlock(&'a DeadlockEvent),
    Cleanup,
    Failure(FailurePoint<'a>),
    Operational(&'static dyn OperationalProjection),
    Native(mssql::IncidentSample<'a>),
    Unavailable,
}

impl<'a> IncidentExplanations<'a> {
    pub fn new(originals: &'a [&'a dyn OriginalProjection<NativeProjection>]) -> Self {
        Self {
            originals: IncidentReferences::new(originals),
            jobs: job_history::JobHistory::new(originals),
            #[cfg(test)]
            explanation_started: std::sync::OnceLock::new(),
        }
    }

    pub fn for_episode_in(&self, episode: &DiagnosticEpisode, roster: &Roster) -> Result<Explanation> {
        for (focus, answer) in episode.source_reads.answers() {
            source_answers::verify_answer(&self.originals, focus, answer)?;
        }
        let links = culprit_protocol::diagnostic_revision::RevisionEvidence::episode_links(episode)?;
        self.validate_ancestry(episode, links)?;
        let report = self.select_report(episode)?;
        // Job history and commit context may read beyond the report and the first basis.
        admit_originals_in(self.originals.all(), roster)?;
        self.explain(episode, report, roster)
    }

    /// The batch has already checked engine ownership for this selection before running any checks.
    pub(super) fn for_replay(
        &self,
        replay: &super::NativeReplay<'_>,
        episode: &DiagnosticEpisode,
    ) -> Result<Explanation> {
        self.explain(episode, self.select_report(episode)?, replay.engine.roster())
    }

    fn select_report<'r>(&self, episode: &'r DiagnosticEpisode) -> Result<Option<SelectedReport<'a, 'r>>> {
        let Some(report) = &episode.report else { return Ok(None) };
        let Some((original, position)) = self.originals.resolve(report.evidence())? else { return Ok(None) };
        let input = match report {
            DiagnosticReport::Blocking { .. } => {
                let activity = activity::recorded(original)?;
                culprit_core::analysis::focused_blocking::validate(
                    activity.source(),
                    &activity.rows(),
                    activity.is_read_complete(),
                )?;
                ReportInput::Blocking(activity)
            }
            DiagnosticReport::CurrentRequestWork { .. } => ReportInput::CurrentRequest,
            DiagnosticReport::Native(report) => ReportInput::Native(report),
            DiagnosticReport::OriginalObservation { .. } => match &episode.signal {
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::Provider { incident },
                    ..
                } => ReportInput::Provider(incident),
                _ => ReportInput::Original(OriginalObservation::select(original, position)?),
            },
        };
        Ok(Some(SelectedReport { input, original, position }))
    }

    fn explain(
        &self,
        episode: &DiagnosticEpisode,
        report: Option<SelectedReport<'a, '_>>,
        roster: &Roster,
    ) -> Result<Explanation> {
        #[cfg(test)]
        self.explanation_started.get_or_init(|| ());
        let mut explanation = match report {
            Some(selected) => from_report(selected, episode, &self.jobs, roster)?,
            None => Explanation::default(),
        };
        source_answers::append(&self.originals, episode, roster, &mut explanation)?;
        if let Some((basis, _)) = self.originals.resolve(&episode.first)? {
            let owner = roster.require(&basis.source().target.engine())?;
            commit_pipeline::append_in(&self.originals, episode, owner, &mut explanation)?;
        }
        deduplicate(&mut explanation.candidates)?;
        Ok(explanation)
    }
}

fn from_report<'a>(
    selected: SelectedReport<'a, '_>,
    episode: &DiagnosticEpisode,
    jobs: &job_history::JobHistory<'a>,
    roster: &Roster,
) -> Result<Explanation> {
    let SelectedReport { original, position, .. } = selected;
    let engine = RetainedAccess::resolve(roster, original.source().target.engine())?;
    match selected.input {
        ReportInput::Blocking(activity) => blocking_impl(&activity, engine),
        ReportInput::CurrentRequest => current_work(original, position, engine.owner(), engine.roster()),
        ReportInput::Native(report) => selected.explain_native(report, engine),
        ReportInput::Original(observation) => observation.explain(original, position, engine),
        ReportInput::Provider(incident) => {
            let native = incident.native();
            let mut explanation = Explanation::from_messages(
                native.title(),
                native.next_step(episode.lifecycle),
                native.verification(),
            );
            if let Some(detail) =
                incident.describe_original(original.source(), &original.records()[position].row().record)
            {
                explanation.append_mechanism_message(detail.explanation);
                if episode.lifecycle != DiagnosticLifecycle::Resolved
                    && let Some(action) = detail.investigation
                {
                    explanation.action = Some(action);
                }
            }
            jobs.annotate(original, position, &mut explanation)?;
            Ok(explanation)
        }
    }
}

fn operational_point(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
) -> Result<&crate::Observation> {
    original
        .records()
        .get(position)
        .and_then(|row| row.row().record.operational())
        .ok_or_else(|| locate_error!(invalid()))
}

pub fn current_work(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    owner: ResolvedEngine,
    roster: &Roster,
) -> Result<Explanation> {
    let point = SingleSource::original(original, owner, roster)?.focused_point(position)?;
    let report = crate::analysis::current_request_work::explain_recorded(
        original.source(),
        std::slice::from_ref(point),
        original.is_read_complete(),
    )?;
    Ok(culprit_checks::views::current_request_work::incident(report, &point.key))
}

pub fn blocking_in(original: &dyn OriginalProjection<NativeProjection>, roster: &Roster) -> Result<Explanation> {
    let source = original.source();
    culprit_evidence::original_projection::admit_records_in(
        source,
        original.records().iter().map(|record| record.row()),
        roster,
    )?;
    let engine = RetainedAccess::resolve(roster, source.target.engine())?;
    blocking_impl(&activity::recorded(original)?, engine)
}

fn blocking_impl(activity: &activity::Activity<'_>, engine: RetainedAccess<'_>) -> Result<Explanation> {
    let source = activity.source();
    let (report, frame) = activity::blocking(activity, engine.roster())?;
    let (_, result) = source.observation.focused_blocking_result().ok_or_else(|| locate_error!(invalid()))?;
    let closure = culprit_checks::views::focused_blocking::FocusedClosure { frame: &frame, result };
    let owner = engine.owner();
    closure.incident(report, owner.spec(), |head, wait, lock| {
        crate::engines::native_spec(owner).focused_lock_guidance(head, wait, lock)
    })
}

pub fn original_observation_in(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    roster: &Roster,
) -> Result<Explanation> {
    let observation = OriginalObservation::select(original, position)?;
    let source = original.source();
    culprit_evidence::original_projection::admit_records_in(
        source,
        original.records().iter().map(|row| row.row()),
        roster,
    )?;
    observation.explain(original, position, RetainedAccess::resolve(roster, source.target.engine())?)
}

impl<'a> OriginalObservation<'a> {
    fn select(original: &'a dyn OriginalProjection<NativeProjection>, position: usize) -> Result<Self> {
        let source = original.source();
        let records = original.records();
        let record = &records.get(position).ok_or_else(|| locate_error!(invalid()))?.row().record;
        let selected = if source.observation.events().is_some() {
            let TelemetryRecord::Deadlock(event) = record else { return Err(locate_error!(invalid())) };
            Self::Deadlock(event)
        } else {
            match source.observation.snapshot().map(|header| header.dataset) {
                Some(SnapshotDataset::Cleanup) => {
                    match record.operational().and_then(|row| row.body.cleanup_observation()) {
                        Some(crate::facts::CleanupObservation::Horizon(_)) => Self::Cleanup,
                        _ => return Err(locate_error!(invalid())),
                    }
                }
                Some(SnapshotDataset::NativeFailures) => Self::Failure(failure_point(original, position)?),
                Some(SnapshotDataset::Operational) => match declared_meaning(source)? {
                    Some(owner) if owner.accepts_original(source, record) => Self::Operational(owner),
                    Some(_) => return Err(locate_error!(invalid())),
                    None => Self::Unavailable,
                },
                Some(SnapshotDataset::Native(dataset)) => Self::Native(dataset.incident_sample(record.operational())?),
                _ => Self::Unavailable,
            }
        };
        culprit_evidence::original_projection::validate_native_records(source, records.iter().map(|row| row.row()))?;
        Ok(selected)
    }

    fn explain(
        self,
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
        engine: RetainedAccess<'_>,
    ) -> Result<Explanation> {
        match self {
            Self::Deadlock(event) => deadlock_observation(original, position, event, engine),
            Self::Cleanup => {
                let report = crate::retained_synthesis::collected_resources::cleanup::from_original(original)?;
                culprit_evidence::original_projection::cleanup::incident(original, position, report)
            }
            Self::Failure(point) => {
                let report = crate::retained_synthesis::collected_resources::native_failures_from_original(original)?;
                failure_observation(original, position, point, report)
            }
            Self::Operational(owner) => Ok(owner.explain_original(original, position)?.unwrap_or_default()),
            Self::Native(sample) => sample.explain(original, position, engine),
            Self::Unavailable => Ok(Explanation::default()),
        }
    }
}

/// A selected failure is meaningful only in an original made entirely of failure points.
fn failure_point(original: &dyn OriginalProjection<NativeProjection>, position: usize) -> Result<FailurePoint<'_>> {
    let mut selected = None;
    for (index, row) in original.records().iter().enumerate() {
        let point = row
            .row()
            .record
            .operational()
            .and_then(|point| point.body.engine_fact())
            .and_then(EngineFact::retained_failure_point)
            .ok_or_else(|| locate_error!(invalid()))?;
        if index == position {
            selected = Some(point);
        }
    }
    selected.ok_or_else(|| locate_error!(invalid()))
}

fn deadlock_observation(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    event: &DeadlockEvent,
    engine: RetainedAccess<'_>,
) -> Result<Explanation> {
    let graph = crate::deadlock::retained(original.source(), engine.owner())?.graph(event)?;
    let incident = culprit_checks::deadlocks::incident::retained(graph, engine.owner())?;
    let reference = original.reference(position)?;
    let mut explanation = incident.try_map_queries(|sql| {
        Ok(DerivedIncidentQuery {
            causal_role: None,
            identity: None,
            sql,
            caller: None,
            evidence: vec![reference.clone()],
        })
    })?;
    deduplicate(&mut explanation.affected)?;
    deduplicate(&mut explanation.candidates)?;
    Ok(explanation)
}

fn failure_observation(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    point: FailurePoint<'_>,
    report: crate::RetainedFailureReport,
) -> Result<Explanation> {
    point.incident(report).try_map_queries(|action| {
        let reference = original.reference(position)?;
        Ok(DerivedIncidentQuery {
            causal_role: None,
            identity: None,
            sql: action.statement.clone(),
            caller: action.client.map(|client| DerivedCaller {
                client: Some(client.clone()),
                session_context: None,
                evidence: reference.clone(),
            }),
            evidence: vec![reference],
        })
    })
}
