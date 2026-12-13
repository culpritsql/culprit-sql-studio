//! Bind the diagnostic source stage to PostgreSQL transaction metadata and its exact original receipts.
use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus, SourceReadQuestion,
};
use crate::telemetry::source_read::invalid;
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
        let (key, _, mechanism) =
            self.transaction_metadata_participant().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let result = self.snapshot_result(
            SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
            original_source,
            original,
            source,
            capture,
            rows,
        )?;
        let sample = match result.optional_point()? {
            Some((receipt, row)) => {
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                    crate::facts::PostgresFact::PostgresTransactionMetadata(point),
                )) = &row.body
                else {
                    return Err(culprit_model::locate_error!(invalid()));
                };
                if result.receipts.result_context.target != source.target {
                    return Err(culprit_model::locate_error!(invalid()));
                }
                Some((receipt, point.as_ref()))
            }
            None => None,
        };
        TransactionMetadataAnswer::from_observation(result.receipts, key, mechanism, sample)
    }
}
