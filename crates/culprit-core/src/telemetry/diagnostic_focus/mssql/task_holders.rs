//! Guarded current task relationships answer only their own original point question, without recovery claims.
use super::{
    CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticFocusUpdate,
    DiagnosticInvestigationIntent, DiagnosticOriginalRow, Result, focused_checkpoint, invalid,
};
use crate::telemetry::EngineDiagnosis;
use culprit_mssql::request_work::page_waits::focus::{self, PageFollowup};

pub fn analyze_diagnostic_page_task_holders(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticOriginalRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    let row = source.focused_point(input, rows)?.ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let (_, PageFollowup::Holders { focus, observation: Some(point) }) =
        focus::recorded_followup(source, Some(row.observation))?
    else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    if previous.target != focus.participant.target {
        return Err(culprit_model::locate_error!(invalid()));
    }
    checkpoint.apply(
        [],
        |before| before.analysis.needs_work() && before.matches_page_task_holder_focus(focus),
        |_| Ok(focus.holder_analysis(row.reference, point).map(EngineDiagnosis::from)),
    )
}
