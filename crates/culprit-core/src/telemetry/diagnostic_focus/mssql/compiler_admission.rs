//! A later compiler-admission read explains the retained affected request without asserting recovery or ownership.
use super::{
    CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticFocusUpdate,
    DiagnosticInvestigationIntent, DiagnosticOriginalRow, Result, focused_checkpoint, invalid,
};
use crate::telemetry::{ActivityCompilationAdmissionFocusResult, EngineDiagnosis, StateSnapshotDescription};
use culprit_mssql::operations::compiler_receipts::CompilationAdmissionReport;

struct CompilerCapture<'a> {
    snapshot: &'a StateSnapshotDescription,
    result: &'a ActivityCompilationAdmissionFocusResult,
    report: Option<CompilationAdmissionReport>,
}

impl CollectionDescription {
    /// Live analysis and retained prerequisites must use the same source, observation bounds
    /// and exact waiter/gateway receipts, even when storage returns the gateways out of order.
    fn compiler_capture(
        &self,
        input: &DiagnosticCaptureRef,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<CompilerCapture<'_>> {
        let invalid = || culprit_model::locate_error!(invalid());
        let snapshot = self.observation.snapshot().ok_or_else(invalid)?;
        let result = self.focused_compilation_admission().ok_or_else(invalid)?;
        if !self.observation.covers_request()
            || !matches!(snapshot.sources.as_slice(), [coverage] if coverage.source == self.source)
            || !result.focus.matches_capture_scope(self)
        {
            return Err(invalid());
        }
        let report = result.report(rows.iter().map(|row| {
            let observation = row.verify(self, input)?.operational().ok_or_else(invalid)?;
            Ok((row.reference, observation))
        }))?;
        Ok(CompilerCapture { snapshot, result, report })
    }

    /// What the expected capture says about the request that waited.
    pub(in crate::telemetry) fn compiler_report(
        &self,
        expected: &DiagnosticCaptureRef,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Option<CompilationAdmissionReport> {
        self.compiler_capture(expected, rows).ok()?.report
    }
}

pub fn analyze_diagnostic_compilation_admission(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticOriginalRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    let CompilerCapture { snapshot, result, report } = source.compiler_capture(input, rows)?;
    if previous.target != result.focus.target {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let update = checkpoint.apply(
        [&result.focus.parent],
        |before| before.owes_primary_analysis() && before.matches_compilation_admission_focus(&result.focus),
        |_| Ok(result.compiler_analysis(snapshot, input, report.as_ref()).map(EngineDiagnosis::from)),
    )?;
    super::super::blocking::with_texts_remembered(update, result.read(input).as_ref())
}
