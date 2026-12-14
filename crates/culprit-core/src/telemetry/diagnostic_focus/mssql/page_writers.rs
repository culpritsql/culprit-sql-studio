//! Writer-plan evidence continues the original wait incident; it never establishes a latch owner or recovery.
use super::{
    CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticFocusUpdate,
    DiagnosticInvestigationIntent, DiagnosticOriginalRow, Result, SourceObservation, focused_checkpoint, invalid,
};
use crate::telemetry::DiagnosticReport;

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
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWritersScope { focus, .. })),
    } = &source.observation
    else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    let context = source.snapshot_read_context()?;
    if previous.target != focus.waiter.participant().target {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let row = if let Some(row) = source.focused_point(input, rows)? {
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWriters(
            point,
        ))) = &row.observation.body
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if !focus.accepts_observation(&context, point) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Some((row.reference, point.as_ref()))
    } else {
        None
    };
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
