//! Writer-plan evidence continues the original wait incident; it never establishes a latch owner or recovery.
use super::{
    CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticFocusUpdate,
    DiagnosticInvestigationIntent, DiagnosticOriginalRow, Result, focused_checkpoint, invalid,
};
use crate::telemetry::DiagnosticReport;
use culprit_mssql::request_work::page_waits::focus::PageFollowup;

/// The caller authenticates the admitted intent and its exact original Activity/page prerequisites. This pure
/// transition checks native result consistency and receipt derivation without replacing those sealed originals.
pub fn analyze_diagnostic_page_writers(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticOriginalRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    let snapshot = source.observation.snapshot().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let row = source.focused_point(input, rows)?;
    let (_, PageFollowup::Writers { focus, observation }) =
        source.page_followup(row.as_ref().map(|row| row.observation))?
    else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    if previous.target != focus.waiter.participant().target {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let row = row.map(|row| row.reference).zip(observation);
    checkpoint.apply(
        focus.references(),
        |before| before.analysis.needs_work() && before.matches_page_wait_writer_focus(focus),
        |before| {
            let previous = match &before.report {
                Some(DiagnosticReport::Native(report)) => Some(report),
                _ => None,
            };
            Ok(focus.writer_analysis(snapshot, row, previous))
        },
    )
}
