//! Bind reopened native rows to the same receipt and source checks used by live reads.
use crate::telemetry::source_read::{
    SourceReadAnswer, SourceReadExecutionScope, SourceReadFocus, VerifiedRead, invalid,
};
use crate::telemetry::{CollectionDescription, ExportedRecord, SourceObservation};
use culprit_model::Result;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, RequiredRows};

impl SourceReadFocus {
    pub(super) fn read_result<'a>(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &'a CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &'a [(&'a DiagnosticEvidenceRef, &'a ExportedRecord)],
    ) -> Result<VerifiedRead<'a>> {
        let header = source.observation.source_read_header().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let execution = SourceReadExecutionScope::from_context(self.question, &header.execution)?;
        let basis_context = self
            .authorized_original_context(original_source, &execution)
            .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if !self.matches_original(original_source, original) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.response_rows(basis_context, source, capture, rows, true)
    }

    /// The caller has either authenticated the trigger for issuance or is checking
    /// an existing answer against independently reopened response rows. This step
    /// establishes only the response, never authority to issue a new answer.
    pub(in crate::telemetry::source_read) fn response_rows<'a>(
        &self,
        basis_context: culprit_protocol::NativeReadContext,
        source: &'a CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &'a [(&'a DiagnosticEvidenceRef, &'a ExportedRecord)],
        complete: bool,
    ) -> Result<VerifiedRead<'a>> {
        let required = if complete && !self.selects_result_rows() { RequiredRows::All } else { RequiredRows::Subset };
        let (receipts, rows) =
            SourceObservation::response_records(source, self, basis_context, capture, rows, required)?;
        Ok(VerifiedRead { receipts, rows })
    }
}

impl SourceReadAnswer {
    /// A response can disprove a saved answer even after the trigger expires.
    /// Authenticate its available rows under the original header, without
    /// granting authority to issue a fresh answer or fill a gap.
    pub(crate) fn verify_reopened_selection(
        &self,
        focus: &SourceReadFocus,
        source: &CollectionDescription,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
        complete: bool,
    ) -> Result<()> {
        let answer = self.own();
        let read = focus.response_rows(answer.original().1.clone(), source, answer.result(), rows, complete)?;
        let compared = self.compared_with(&focus.prerequisite, read, complete);
        compared.unwrap_or_else(|| Err(culprit_model::locate_error!(invalid())))
    }
}
