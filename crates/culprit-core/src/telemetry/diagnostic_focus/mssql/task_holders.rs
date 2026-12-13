//! Guarded current task relationships answer only their own original point question, without recovery claims.
use super::{
    CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticFocusUpdate,
    DiagnosticInvestigationIntent, ReferencedObservation, Result, SourceObservation, TelemetryRecord,
    focused_checkpoint, invalid,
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
        |_| Ok(focus.holder_analysis(row.reference, point)),
    )
}
