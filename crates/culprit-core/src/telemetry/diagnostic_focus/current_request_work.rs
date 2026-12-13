//! Current native work explains the original request without resolving its symptom or assigning its cause.
use super::{DiagnosticCheckpoint, DiagnosticFocusUpdate, ReferencedObservation, focused_checkpoint, invalid};
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::{CollectionDescription, DiagnosticInvestigationIntent, DiagnosticReport, TelemetryRecord};
use culprit_model::error::Result;
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;
use culprit_protocol::diagnostic_revision::FocusResult;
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
        |_| {
            if result.binding == FocusedRequestBinding::Matched
                && result.membership == FocusedRequestMembership::Observed
                && let Some(row) = rows.first()
            {
                let report = DiagnosticReport::CurrentRequestWork { observation: row.reference.clone() };
                if snapshot.coverage_state().is_ok_and(|state| state == culprit_model::coverage::SourceState::Collected)
                {
                    return Ok(FocusResult::analyzed(report));
                }
                return Ok(FocusResult::partial(Some(report), DiagnosticAnalysisIssue::EvidenceUnavailable));
            }
            Ok(FocusResult::missing_detail(result.binding))
        },
    )
}
