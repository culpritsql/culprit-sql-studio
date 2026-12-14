//! A later compiler-admission read explains the retained affected request without asserting recovery or ownership.
use super::{
    CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticFocusUpdate,
    DiagnosticInvestigationIntent, ReferencedObservation, Result, TelemetryRecord, focused_checkpoint, invalid,
};
use crate::telemetry::{ActivityCompilationAdmissionFocusResult, StateSnapshotDescription};
use culprit_mssql::operations::compiler_receipts::CompilationAdmissionReport;
use culprit_protocol::DiagnosticEvidenceRef;

pub type DiagnosticCompilerRow<'a> = ReferencedObservation<'a, crate::Observation>;

struct CompilerCapture<'a> {
    snapshot: &'a StateSnapshotDescription,
    result: &'a ActivityCompilationAdmissionFocusResult,
    report: Option<CompilationAdmissionReport>,
}

impl CollectionDescription {
    /// Live analysis and retained prerequisites must use the same source, observation bounds
    /// and exact waiter/gateway receipts, even when storage returns the gateways out of order.
    fn compiler_capture<'r>(
        &self,
        rows: impl IntoIterator<Item = (&'r DiagnosticEvidenceRef, &'r crate::Observation)>,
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
        let report = result.report(rows.into_iter().map(|(reference, row)| {
            reference.validate_canonical_record(self, &TelemetryRecord::Operational(row.clone()))?;
            Ok((reference, row))
        }))?;
        Ok(CompilerCapture { snapshot, result, report })
    }

    pub(in crate::telemetry) fn matches_compiler_report<'r>(
        &self,
        expected: &CompilationAdmissionReport,
        rows: impl IntoIterator<Item = (&'r DiagnosticEvidenceRef, &'r crate::Observation)>,
    ) -> bool {
        self.compiler_capture(rows).is_ok_and(|input| input.report.is_some_and(|report| report.same_inputs(expected)))
    }
}

pub fn analyze_diagnostic_compilation_admission(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticCompilerRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    if !rows.iter().all(|row| row.reference.belongs_to(input)) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let CompilerCapture { snapshot, result, report } =
        source.compiler_capture(rows.iter().map(|row| (row.reference, row.observation)))?;
    if previous.target != result.focus.target {
        return Err(culprit_model::locate_error!(invalid()));
    }
    checkpoint.apply(
        [&result.focus.parent],
        |before| before.owes_primary_analysis() && before.matches_compilation_admission_focus(&result.focus),
        |_| Ok(result.compiler_analysis(snapshot, report.as_ref())),
    )
}
