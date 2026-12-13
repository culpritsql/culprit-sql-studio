//! Current native work explains the original request without resolving its symptom or assigning its cause.
use super::{DiagnosticCheckpoint, DiagnosticFocusUpdate, ReferencedObservation, focused_checkpoint, invalid};
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::{
    CollectionDescription, DiagnosticEpisode, DiagnosticInvestigationIntent, DiagnosticReport, FocusedRequestResult,
    StateSnapshotDescription, TelemetryRecord,
};
use culprit_model::error::Result;
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_protocol::{DiagnosticAnalysisStatus, collector_fleet::DiagnosticAnalysisIssue};
use culprit_protocol::{DiagnosticCaptureRef, MAX_FOCUSED_REQUEST_OBSERVATIONS};

pub type DiagnosticCurrentRequestWorkRow<'a> = ReferencedObservation<'a, crate::Observation>;

pub fn analyze_diagnostic_current_request_work(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticCurrentRequestWorkRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    let Some((_, snapshot, result)) = source.observation.current_request_work_result() else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    let focus = result
        .focus
        .as_deref()
        .filter(|focus| focus.is_current_request_work_focus())
        .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    if !source.observation.covers_request()
        || !result.is_valid_source(source, snapshot)
        || rows.len() != snapshot.records as usize
        || rows.len() > MAX_FOCUSED_REQUEST_OBSERVATIONS
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    for row in rows {
        if row.reference.capture_ref() != *input
            || !row.observation.is_valid()
            || !matches!(&row.observation.body, crate::ObservationBody::Engine(fact) if fact.fits_current_request_work_source(source))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        row.reference.validate_canonical_record(source, &TelemetryRecord::Operational(row.observation.clone()))?;
    }
    checkpoint.apply(
        [&focus.parent],
        |before| before.analysis.needs_work() && before.matches_current_request_work_focus(focus),
        |next| {
            // The original remains pinned after symptom recovery; current counters are never copied into it.
            apply_result(next, result, snapshot, rows.first());
            Ok(())
        },
    )
}

fn apply_result(
    episode: &mut DiagnosticEpisode,
    result: &FocusedRequestResult,
    snapshot: &StateSnapshotDescription,
    row: Option<&DiagnosticCurrentRequestWorkRow<'_>>,
) {
    if result.binding == FocusedRequestBinding::Matched
        && result.membership == FocusedRequestMembership::Observed
        && let Some(row) = row
    {
        episode.report = Some(DiagnosticReport::CurrentRequestWork { observation: row.reference.clone() });
        if snapshot.coverage_state().is_ok_and(|state| state == culprit_model::coverage::SourceState::Collected) {
            episode.analysis = DiagnosticAnalysisStatus::Analyzed;
            episode.issue = None;
            return;
        }
    }
    // Missing, partial and unverified points cannot complete an owed explanation, including after recovery.
    episode.analysis = DiagnosticAnalysisStatus::Partial;
    episode.issue = Some(match result.binding {
        FocusedRequestBinding::ParticipantChanged | FocusedRequestBinding::ParticipantMissing => {
            DiagnosticAnalysisIssue::NativeContextGone
        }
        _ => DiagnosticAnalysisIssue::EvidenceUnavailable,
    });
}
