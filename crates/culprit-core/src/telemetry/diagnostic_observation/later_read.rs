//! What no poll shows, a later read can find for several requests of one poll. A row opens an incident, or it shows one
//! again that an earlier read opened. The same row number in another read says nothing about it.
use crate::telemetry::diagnostic_observation::{invalid, stays_unanswered, waits::points_worth_a_case};
use crate::telemetry::{
    ActivityFrameEvidence, CollectionDescription, DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticFocusPlan,
    DiagnosticFocusUpdate, DiagnosticInvestigationIntent, DiagnosticObservationUpdate, DiagnosticOriginalRow,
    DiagnosticRecoveryProof, DiagnosticRevision, DiagnosticSignal, is_proven, plan_from_later_row,
};
use culprit_model::{Result, UtcInstant, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, MAX_DIAGNOSTIC_INPUTS,
    diagnostic_revision::{FocusPlan, Miss, RevisionEpisode},
};
use std::collections::{BTreeMap, BTreeSet};

/// The storage owner authenticates the read and the poll that it was for. The history of the incident that asked for the
/// read names it, and its general question goes on whatever the read shows.
pub fn observe_diagnostic_later_read(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticOriginalRow<'_>],
    poll: &ActivityFrameEvidence<'_>,
    previous: Option<&DiagnosticCheckpoint>,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticObservationUpdate> {
    DiagnosticCheckpoint::check_observation(previous, &source.target, input, analyzed_at)?;
    check_read(source, input, rows, poll, intent)?;
    let prior = previous.map(|checkpoint| checkpoint.episodes.as_slice()).unwrap_or_default();
    let by_id = prior.iter().map(|episode| (episode.id.as_str(), episode)).collect::<BTreeMap<_, _>>();
    let scope = poll.source().diagnostic_scope()?;
    let mut episodes = prior.to_vec();
    let (mut points, mut revisions, mut focuses) = (Vec::new(), Vec::new(), Vec::new());
    for (ordinal, row) in rows.iter().enumerate() {
        if row.reference.row_ordinal as usize != ordinal || !row.reference.belongs_to(input) {
            return Err(locate_error!(invalid()));
        }
        let plan: DiagnosticFocusPlan = plan_from_later_row(source, row.record, row.reference, poll)?;
        let signal = plan_from_later_row(source, row.record, row.reference, poll)?;
        let FocusPlan::Ready(signal) = signal else { continue };
        points.push((start(poll, *signal, row.reference)?, plan));
    }
    // An incident that an earlier read opened keeps its question, which is about the row of that read.
    let going_on = |point: &DiagnosticEpisode| {
        let has_other_row = !by_id.contains_key(point.id.as_str());
        prior.iter().position(|episode| has_other_row && episode.goes_on_with(&point.signal, &scope))
    };
    let mut seen_again = BTreeSet::new();
    let is_open = |point: &DiagnosticEpisode| by_id.contains_key(point.id.as_str()) || going_on(point).is_some();
    for (mut point, plan) in points_worth_a_case(points, is_open) {
        if let Some(place) = going_on(&point) {
            // Several tasks of a request can wait for one page.
            if seen_again.insert(place) && prior[place].last_seen_at < point.first_seen_at {
                episodes[place].history_mut().observe(&point.first_seen_at, &point.first)?;
            }
            continue;
        }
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
    for (before, episode) in prior.iter().zip(&mut episodes) {
        if !before.lifecycle.has_ended()
            && let Some(proof) = before.ended_by_later_read(source, input, rows, poll, intent)?
        {
            *episode = ended(before, proof)?;
        }
        if let Some(revision) = DiagnosticRevision::between(Some(before), episode.clone(), analyzed_at)? {
            // The next revision counts on from this one.
            episode.clone_from(&revision.episode);
            revisions.push(revision);
        }
    }
    let opened = revisions.iter().filter(|revision| revision.previous_revision.is_none());
    episodes.extend(opened.map(|revision| revision.episode.clone()));
    episodes.retain(DiagnosticEpisode::retained_in_checkpoint);
    let (watches, ended, recorded) = previous.map(DiagnosticCheckpoint::remembered).unwrap_or_default();
    let commit = DiagnosticFocusUpdate::publish(&source.target, input, watches, ended, recorded, episodes, revisions)?;
    Ok(commit.with_focuses(focuses))
}

fn ended(before: &DiagnosticEpisode, proof: DiagnosticRecoveryProof) -> Result<DiagnosticEpisode> {
    let mut next = before.clone();
    next.history_mut().mark_absent(Miss::Over(proof), &before.last_seen_at, |_, _| false)?;
    let mut next = next.settle_recovery()?;
    if let Some(issue) = stays_unanswered(before) {
        (next.analysis, next.issue) = (DiagnosticAnalysisStatus::Unresolved, Some(issue));
    }
    Ok(next)
}

fn check_read(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticOriginalRow<'_>],
    poll: &ActivityFrameEvidence<'_>,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<()> {
    if rows.len() > MAX_DIAGNOSTIC_INPUTS {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    let original = source.original_poll().ok_or_else(|| locate_error!(invalid()))?;
    if source.captured_range()?.scope_id != input.source_scope_id
        || source.observation.snapshot().is_none_or(|snapshot| snapshot.records as usize != rows.len())
        || !poll.belongs_to(&original)
    {
        return Err(locate_error!(invalid()));
    }
    let Some(intent) = intent else { return Ok(()) };
    if !intent.matches_result_source(source) {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    if !is_proven(&intent.focus, poll, None)? {
        return Err(locate_error!(
            DeliveryProblem::Integrity.error(),
            "delivery.diagnostic_later_read.poll_shows_question"
        ));
    }
    Ok(())
}

fn start(
    poll: &ActivityFrameEvidence<'_>,
    signal: DiagnosticSignal,
    row: &DiagnosticEvidenceRef,
) -> Result<DiagnosticEpisode> {
    let observed_at = signal.seen_by_read().and_then(|seen| UtcInstant::parse(seen.observed_at).ok());
    let observed_at = observed_at.ok_or_else(|| locate_error!(invalid()))?;
    DiagnosticEpisode::start(poll.source().diagnostic_scope()?, signal, observed_at, row.clone())
}
