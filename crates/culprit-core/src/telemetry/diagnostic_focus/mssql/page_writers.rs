//! Writer-plan evidence continues the original wait incident; it never establishes a latch owner or recovery.
use super::{
    CollectionDescription, DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticCaptureRef,
    DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticFocusUpdate, DiagnosticInvestigationIntent, DiagnosticReport,
    ReferencedObservation, Result, SourceObservation, TelemetryRecord, focused_checkpoint, invalid,
};
use crate::telemetry::NativeDiagnosticReport;
use crate::telemetry::PageWaitWriterFocus;
use culprit_mssql::request_work::page_waits::writers::PageWriterTargetState;
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;

pub type DiagnosticPageWriterRow<'a> = ReferencedObservation<'a, crate::Observation>;

/// The caller authenticates the admitted intent and its exact original Activity/page prerequisites. This pure
/// transition checks native result consistency and receipt derivation without replacing those sealed originals.
pub fn analyze_diagnostic_page_writers(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticPageWriterRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWritersScope { focus, .. })),
    } = &source.observation
    else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    let context = source.snapshot_read_context()?;
    if !source.observation.covers_request()
        || previous.target != focus.waiter.participant().target
        || rows.len() != snapshot.records as usize
        || rows.len() > 1
        || rows.iter().any(|row| {
            !matches!(&row.observation.body, crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWriters(point))) if focus.accepts_observation(&context, point))
        })
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    for row in rows {
        if row.reference.capture_ref() != *input {
            return Err(culprit_model::locate_error!(invalid()));
        }
        row.reference.validate_canonical_record(source, &TelemetryRecord::Operational(row.observation.clone()))?;
    }
    checkpoint.apply(
        focus.references(),
        |before| before.analysis.needs_work() && before.matches_page_wait_writer_focus(focus),
        |next| {
            apply_writer_result(next, source, focus, rows.first());
            Ok(())
        },
    )
}

fn apply_writer_result(
    episode: &mut DiagnosticEpisode,
    source: &CollectionDescription,
    focus: &PageWaitWriterFocus,
    row: Option<&DiagnosticPageWriterRow<'_>>,
) {
    let Some(row) = row else {
        episode.analysis = DiagnosticAnalysisStatus::Unresolved;
        episode.issue = Some(DiagnosticAnalysisIssue::EvidenceUnavailable);
        return;
    };
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWriters(
        point,
    ))) = &row.observation.body
    else {
        return;
    };
    let blocking_contexts = match &episode.report {
        Some(DiagnosticReport::Native(NativeDiagnosticReport::PageWait { blocking_contexts, .. }))
        | Some(DiagnosticReport::Native(NativeDiagnosticReport::PageWaitWriters { blocking_contexts, .. })) => {
            blocking_contexts.clone()
        }
        _ => vec![],
    };
    episode.report = Some(DiagnosticReport::Native(NativeDiagnosticReport::PageWaitWriters {
        observation: row.reference.clone(),
        page: Box::new(focus.page.clone()),
        candidates: focus.candidates.iter().map(|candidate| candidate.parent.clone()).collect(),
        blocking_contexts,
    }));
    let incomplete = source
        .observation
        .snapshot()
        .is_none_or(|snapshot| snapshot.sources.iter().any(|source| !source.complete_scope))
        || point.candidates.iter().any(|candidate| candidate.relation == PageWriterRelation::Unavailable);
    let issue = match point.target_state {
        PageWriterTargetState::ChangedTarget => Some(DiagnosticAnalysisIssue::SourceChanged),
        PageWriterTargetState::NoLongerObserved | PageWriterTargetState::Unavailable => {
            Some(DiagnosticAnalysisIssue::EvidenceUnavailable)
        }
        PageWriterTargetState::CurrentMapped if incomplete => Some(DiagnosticAnalysisIssue::EvidenceUnavailable),
        PageWriterTargetState::CurrentMapped
            if point.candidates.iter().any(|candidate| candidate.relation == PageWriterRelation::Unsupported) =>
        {
            Some(DiagnosticAnalysisIssue::Unsupported)
        }
        PageWriterTargetState::CurrentMapped => None,
    };
    episode.analysis = match (point.target_state, &issue) {
        (PageWriterTargetState::CurrentMapped, None) => DiagnosticAnalysisStatus::Analyzed,
        (PageWriterTargetState::CurrentMapped, Some(DiagnosticAnalysisIssue::EvidenceUnavailable)) => {
            DiagnosticAnalysisStatus::Partial
        }
        _ => DiagnosticAnalysisStatus::Unresolved,
    };
    episode.issue = issue;
    // Native lifecycle, last-seen clocks, peak points and any earlier recovery proof remain unchanged. A missing
    // or different current plan/page says nothing about whether the original waiting request recovered.
}
