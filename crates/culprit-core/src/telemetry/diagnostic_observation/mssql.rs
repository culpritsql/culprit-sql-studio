//! One authenticated page population may identify several independent task points.
//! A reused task address never joins separate incidents.
use crate::telemetry::diagnostic_observation::{invalid, waits::points_worth_a_case};
use crate::telemetry::focus::page_task_signal;
use crate::telemetry::{
    ActivityFrameEvidence, CollectionDescription, DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticFocusPlan,
    DiagnosticFocusUpdate, DiagnosticInvestigationIntent, DiagnosticObservationUpdate, DiagnosticOriginalRow,
    DiagnosticRevision, DiagnosticSignal, is_proven, plan_page_task_holder_focus,
};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, MAX_DIAGNOSTIC_INPUTS};
use std::collections::BTreeMap;

/// The storage owner authenticates both original captures. The trigger's own history names this capture, and its general
/// question goes on whatever the tasks show.
pub fn observe_diagnostic_page_tasks(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticOriginalRow<'_>],
    original: &ActivityFrameEvidence<'_>,
    previous: Option<&DiagnosticCheckpoint>,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticObservationUpdate> {
    DiagnosticCheckpoint::check_observation(previous, &source.target, input, analyzed_at)?;
    check_population(source, input, rows, original, intent)?;
    let prior = previous.map(|checkpoint| checkpoint.episodes.as_slice()).unwrap_or_default();
    let by_id = prior.iter().map(|episode| (episode.id.as_str(), episode)).collect::<BTreeMap<_, _>>();
    let (mut points, mut revisions, mut focuses) = (Vec::new(), Vec::new(), Vec::new());
    for (ordinal, row) in rows.iter().enumerate() {
        if row.reference.row_ordinal as usize != ordinal || !row.reference.belongs_to(input) {
            return Err(locate_error!(invalid()));
        }
        let plan = plan_page_task_holder_focus(source, row.record, row.reference, original)?;
        let Some(signal) = page_task_signal(source, row.record, row.reference, original)? else { continue };
        points.push((start_task_episode(original, signal, row.reference)?, plan));
    }
    for (mut point, plan) in points_worth_a_case(points, |id| by_id.contains_key(id)) {
        match plan {
            DiagnosticFocusPlan::Ready(question) => {
                let episode = by_id.get(point.id.as_str()).copied().unwrap_or(&point);
                if !episode.matches_focus(&question) {
                    return Err(locate_error!(invalid()));
                }
                if episode.analysis.needs_work() {
                    focuses.push((episode.id.clone(), *question));
                }
            }
            // Its incident says which right the answer needs.
            DiagnosticFocusPlan::Unavailable(issue) => {
                (point.analysis, point.issue) = (DiagnosticAnalysisStatus::Unresolved, Some(issue));
            }
            DiagnosticFocusPlan::NotRequired => continue,
        }
        if !by_id.contains_key(point.id.as_str()) {
            revisions.extend(DiagnosticRevision::between(None, point, analyzed_at)?);
        }
    }
    let mut episodes = prior.to_vec();
    let (watch, ended, recorded) = previous.map(DiagnosticCheckpoint::remembered).unwrap_or_default();
    // A task without a question left belongs to the history alone.
    let open = revisions.iter().map(|revision| &revision.episode).filter(|episode| episode.retained_in_checkpoint());
    episodes.extend(open.cloned());
    let commit = DiagnosticFocusUpdate::publish(&source.target, input, watch, ended, recorded, episodes, revisions)?;
    Ok(commit.with_focuses(focuses))
}

fn check_population(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticOriginalRow<'_>],
    original: &ActivityFrameEvidence<'_>,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<()> {
    if rows.len() > MAX_DIAGNOSTIC_INPUTS {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    let activity = source
        .page_wait_targets()
        .and_then(|capture| capture.original_activity)
        .ok_or_else(|| locate_error!(invalid()))?;
    if source.captured_range()?.scope_id != input.source_scope_id
        || source.observation.snapshot().is_none_or(|snapshot| snapshot.records as usize != rows.len())
        || original.source().captured_range()?.scope_id != activity.source_scope_id
        || original.capture_ref().as_ref().is_some_and(|actual| actual != activity)
    {
        return Err(locate_error!(invalid()));
    }
    if let Some(intent) = intent {
        if !intent.matches_result_source(source) {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        if !is_proven(&intent.focus, original, None)? {
            return Err(locate_error!(
                DeliveryProblem::Integrity.error(),
                "delivery.diagnostic_mssql.population.original_frame_matches"
            ));
        }
    }
    Ok(())
}

fn start_task_episode(
    frame: &ActivityFrameEvidence<'_>,
    signal: DiagnosticSignal,
    page: &DiagnosticEvidenceRef,
) -> Result<DiagnosticEpisode> {
    let observed_at = signal.task_point().map(|point| culprit_model::UtcInstant::parse(point.observed_at()));
    let observed_at = observed_at.and_then(|at| at.ok()).ok_or_else(|| locate_error!(invalid()))?;
    DiagnosticEpisode::start(frame.source().diagnostic_scope()?, signal, observed_at, page.clone())
}
