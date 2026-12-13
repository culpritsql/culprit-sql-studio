//! One authenticated page population may identify several independent task points.
//! A reused task address never joins separate incidents.
use crate::telemetry::diagnostic_observation::invalid;
use crate::telemetry::{
    ActivityFrameEvidence, CollectionDescription, DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticFocus,
    DiagnosticFocusPlan, DiagnosticFocusRow, DiagnosticFocusUpdate, DiagnosticInvestigationIntent,
    DiagnosticObservationUpdate, DiagnosticRevision, DiagnosticSignal, MssqlDiagnosticFocus, MssqlDiagnosticSignal,
    PageTaskHolderFocus, plan_page_task_holder_focus,
};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    CollectionStop, DiagnosticAnalysisStatus, DiagnosticCaptureRef, MAX_DIAGNOSTIC_EPISODES, MAX_DIAGNOSTIC_INPUTS,
    PagePrerequisite, collector_fleet::DiagnosticAnalysisIssue,
};
use std::collections::BTreeMap;

/// The storage owner authenticates both original captures. Missing tasks cannot resolve the trigger.
pub fn observe_diagnostic_page_tasks(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticFocusRow<'_>],
    original: &ActivityFrameEvidence<'_>,
    previous: Option<&DiagnosticCheckpoint>,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticObservationUpdate> {
    DiagnosticCheckpoint::check_observation(previous, &source.target, input, analyzed_at)?;
    check_population(source, input, rows, original, intent)?;
    let prior = previous.map(|checkpoint| checkpoint.episodes.as_slice()).unwrap_or_default();
    let by_id = prior.iter().map(|episode| (episode.id.as_str(), episode)).collect::<BTreeMap<_, _>>();
    let mut revisions = Vec::new();
    let mut focuses = Vec::new();
    let mut saw_task = false;
    for (ordinal, row) in rows.iter().enumerate() {
        if row.reference.row_ordinal as usize != ordinal || !row.reference.belongs_to(input) {
            return Err(locate_error!(invalid()));
        }
        let plan = plan_page_task_holder_focus(source, row.observation, row.reference, original)?;
        saw_task |= row.observation.task_wait.is_some();
        let DiagnosticFocusPlan::Ready(question) = plan else { continue };
        let DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageTaskHolders { focus }) = question.as_ref() else {
            return Err(locate_error!(invalid()));
        };
        let point = start_task_episode(original, focus)?;
        let existing = by_id.get(point.id.as_str()).copied();
        let episode = existing.unwrap_or(&point);
        if !episode.matches_page_task_holder_focus(focus) {
            return Err(locate_error!(invalid()));
        }
        if episode.analysis.needs_work() {
            focuses.push((episode.id.clone(), *question));
        }
        if existing.is_none() {
            if prior.len() + revisions.len() >= MAX_DIAGNOSTIC_EPISODES {
                return Err(CollectionStop::RowLimit.error());
            }
            revisions
                .push(DiagnosticRevision::between(None, point, analyzed_at)?.ok_or_else(|| locate_error!(invalid()))?);
        }
    }
    let mut episodes = prior.to_vec();
    episodes.extend(revisions.iter().map(|revision| revision.episode.clone()));
    if let Some(intent) = intent
        && let Some(trigger) = episodes.iter_mut().find(|episode| intent.matches_episode(episode))
        && let Some(revision) = population_result(trigger, intent, saw_task, analyzed_at)?
    {
        *trigger = revision.episode.clone();
        revisions.push(revision);
    }
    let commit = DiagnosticFocusUpdate::publish(&source.target, input, episodes, revisions)?;
    Ok(DiagnosticObservationUpdate { revisions: commit.revisions, checkpoint: commit.checkpoint, focuses })
}

fn check_population(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticFocusRow<'_>],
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
        let Some(PagePrerequisite::Tasks { activity, context, requests }) = intent.focus.page_prerequisite() else {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        };
        if !intent.matches_result_source(source) {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        original.verify_page_population_frame(activity, context, requests, intent)?;
    }
    Ok(())
}

/// A population read cannot by itself complete the triggering request's explanation.
fn population_result(
    trigger: &DiagnosticEpisode,
    intent: &DiagnosticInvestigationIntent,
    saw_task: bool,
    analyzed_at: &str,
) -> Result<Option<DiagnosticRevision>> {
    let mut next = trigger.clone();
    next.analysis = if saw_task { DiagnosticAnalysisStatus::Partial } else { DiagnosticAnalysisStatus::Unresolved };
    next.issue = Some(DiagnosticAnalysisIssue::EvidenceUnavailable);
    let inputs = intent.focus.references().collect::<Vec<_>>();
    DiagnosticRevision::with_inputs(Some(trigger), next, analyzed_at, &inputs)
}

fn start_task_episode(frame: &ActivityFrameEvidence<'_>, focus: &PageTaskHolderFocus) -> Result<DiagnosticEpisode> {
    let signal = DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait {
        key: focus.participant.original.key.clone(),
        statement_identity: focus.participant.statement_identity.clone(),
        parent: Box::new(focus.participant.parent.clone()),
        page: Box::new(focus.page.clone()),
        task: Box::new(focus.task.clone()),
        database_writable: focus.participant.database_writable.ok_or_else(|| locate_error!(invalid()))?,
    });
    DiagnosticEpisode::start(
        frame.source().diagnostic_scope()?,
        signal,
        focus.task.observed_at.clone(),
        focus.page.clone(),
    )
}
