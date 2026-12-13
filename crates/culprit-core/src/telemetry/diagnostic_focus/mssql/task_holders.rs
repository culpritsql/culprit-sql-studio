//! Guarded current task relationships answer only their own original point question, without recovery claims.
use super::{
    CollectionDescription, DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticCaptureRef,
    DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticFocusUpdate, DiagnosticInvestigationIntent, DiagnosticReport,
    PageWaitRequestState, ReferencedObservation, Result, SourceObservation, TelemetryRecord, focused_checkpoint,
    invalid,
};
use crate::telemetry::NativeDiagnosticReport;
use crate::telemetry::{PageTaskHolderFocus, PageTaskHolderObservation};
use culprit_mssql::request_work::page_waits::{
    PageWaitRelation, holders::PageTaskHolderRelation, writers::PageWriterTargetState,
};

pub type DiagnosticPageTaskHolderRow<'a> = ReferencedObservation<'a, crate::Observation>;

pub fn analyze_diagnostic_page_task_holders(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticPageTaskHolderRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHoldersScope { focus, .. })),
    } = &source.observation
    else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    let context = source.snapshot_read_context()?;
    if !source.observation.covers_request()
        || previous.target != focus.participant.target
        || rows.len() != snapshot.records as usize
        || rows.len() != 1
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let row = &rows[0];
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHolders(
        point,
    ))) = &row.observation.body
    else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    if row.reference.row_ordinal != 0
        || !focus.accepts_observation(&context, point)
        || row.reference.capture_ref() != *input
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    row.reference.validate_canonical_record(source, &TelemetryRecord::Operational(row.observation.clone()))?;
    checkpoint.apply(
        [],
        |before| before.analysis.needs_work() && before.matches_page_task_holder_focus(focus),
        |next| {
            apply_result(next, focus, row, point);
            Ok(())
        },
    )
}

fn apply_result(
    episode: &mut DiagnosticEpisode,
    focus: &PageTaskHolderFocus,
    row: &DiagnosticPageTaskHolderRow<'_>,
    point: &PageTaskHolderObservation,
) {
    episode.report = Some(DiagnosticReport::Native(NativeDiagnosticReport::PageTaskHolders {
        observation: row.reference.clone(),
        page: Box::new(focus.page.clone()),
        parent: Box::new(focus.participant.parent.clone()),
    }));
    let issue = match point.target_state {
        PageWriterTargetState::ChangedTarget => Some(DiagnosticAnalysisIssue::SourceChanged),
        PageWriterTargetState::NoLongerObserved => Some(DiagnosticAnalysisIssue::NativeContextGone),
        PageWriterTargetState::Unavailable => Some(DiagnosticAnalysisIssue::EvidenceUnavailable),
        PageWriterTargetState::CurrentMapped => point_issue(point),
    };
    episode.analysis =
        if issue.is_none() { DiagnosticAnalysisStatus::Analyzed } else { DiagnosticAnalysisStatus::Unresolved };
    episode.issue = issue;
    // The original native clock, task receipt and uncertain lifecycle never change. The finished point question
    // retires from the volatile checkpoint; this revision and all three raw receipts remain immutable history.
}

fn point_issue(point: &PageTaskHolderObservation) -> Option<DiagnosticAnalysisIssue> {
    let points = [&point.before, &point.after];
    if points.iter().any(|point| {
        point.request != PageWaitRequestState::SameStatement || point.wait != PageWaitRelation::OriginalObserved
    }) {
        return Some(DiagnosticAnalysisIssue::NativeContextGone);
    }
    if points.iter().any(|point| point.holder.relation == PageTaskHolderRelation::Unavailable) {
        return Some(DiagnosticAnalysisIssue::EvidenceUnavailable);
    }
    if points.iter().any(|point| point.holder.relation == PageTaskHolderRelation::Changed) {
        return Some(DiagnosticAnalysisIssue::SourceChanged);
    }
    points
        .iter()
        .any(|point| point.holder.relation != PageTaskHolderRelation::QualifiedRequest)
        .then_some(DiagnosticAnalysisIssue::MissingNativeIdentity)
}
