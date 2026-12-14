//! Bind the diagnostic source stage to PostgreSQL transaction metadata and its exact original receipts.
use super::PostgresAnswer;
use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus, SourceReadQuestion,
};
use crate::telemetry::source_read::{answer::response::SourceReadResponse, invalid};
use culprit_postgres_knowledge::transaction_metadata::TransactionMetadataAnswer;
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::DiagnosticCaptureRef;

impl SourceReadFocus {
    /// Bind one PostgreSQL result to the original observed request and source capture.
    pub fn transaction_metadata_answer(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<TransactionMetadataAnswer> {
        self.read_result(
            SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
            original_source,
            original,
            source,
            capture,
            rows,
        )?
        .transaction_metadata(self)
    }
}

impl PostgresAnswer {
    pub(in crate::telemetry::source_read) fn matches_reopened_answer(
        &self,
        focus: &SourceReadFocus,
        response: SourceReadResponse<'_>,
    ) -> Result<bool> {
        let Self::TransactionMetadata(answer) = self;
        if response.rows.missing_singleton() {
            return Ok(answer.observation.is_some());
        }
        Ok(response.transaction_metadata(focus)? == **answer)
    }
}

impl SourceReadResponse<'_> {
    fn transaction_metadata(self, focus: &SourceReadFocus) -> Result<TransactionMetadataAnswer> {
        let (key, _, mechanism) =
            focus.transaction_metadata_participant().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let sample = self
            .optional_point()?
            .map(|(receipt, row)| {
                row.transaction_metadata_point(self.rows.source())
                    .map(|point| (receipt, point))
                    .ok_or_else(|| culprit_model::locate_error!(invalid()))
            })
            .transpose()?;
        TransactionMetadataAnswer::from_observation(self.receipts, key, mechanism, sample)
    }
}
