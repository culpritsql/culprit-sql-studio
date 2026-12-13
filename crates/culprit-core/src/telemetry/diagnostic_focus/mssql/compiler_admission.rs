//! A later compiler-admission read explains the retained affected request without asserting recovery or ownership.
use super::{
    CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticFocusUpdate,
    DiagnosticInvestigationIntent, ReferencedObservation, Result, SourceObservation, TelemetryRecord,
    focused_checkpoint, invalid,
};

pub type DiagnosticCompilerRow<'a> = ReferencedObservation<'a, crate::Observation>;

pub fn analyze_diagnostic_compilation_admission(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticCompilerRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope { result })),
    } = &source.observation
    else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    if !source.observation.covers_request()
        || !result.focus.matches_capture_scope(source)
        || previous.target != result.focus.target
        || rows.len() != snapshot.records as usize
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let report = result.report(rows.iter().map(|row| (row.reference, row.observation)))?;
    for row in rows {
        if row.reference.capture_ref() != *input {
            return Err(culprit_model::locate_error!(invalid()));
        }
        row.reference.validate_canonical_record(source, &TelemetryRecord::Operational(row.observation.clone()))?;
    }
    checkpoint.apply(
        [&result.focus.parent],
        |before| before.owes_primary_analysis() && before.matches_compilation_admission_focus(&result.focus),
        |_| Ok(result.compiler_analysis(snapshot, report.as_ref())),
    )
}
