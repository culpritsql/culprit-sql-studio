//! Bind the diagnostic source stage to PostgreSQL transaction metadata and its exact original receipts.
use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus, SourceReadQuestion,
};
use crate::telemetry::source_read::invalid;
use crate::telemetry::transaction_metadata_fits_source;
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
        )?;
        if result.snapshot.records as usize != rows.len() || rows.len() > 1 {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let mut observation = None;
        let mut request_end = None;
        let mut overflowed_backends = vec![];
        if let Some((reference, row)) = rows.first() {
            let crate::Observation {
                body:
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                        crate::facts::PostgresFact::PostgresTransactionMetadata(point),
                    )),
                ..
            } = result.point(reference, row)?
            else {
                return Err(culprit_model::locate_error!(invalid()));
            };
            if reference.row_ordinal != 0 || !transaction_metadata_fits_source(point, source) || point.focus != *key {
                return Err(culprit_model::locate_error!(invalid()));
            }
            observation = Some((*reference).clone());
            request_end = Some(point.request_end);
            overflowed_backends = point.overflowed_backends();
        }
        let answer = TransactionMetadataAnswer {
            basis: self.basis.as_ref().clone(),
            basis_context: self.original_context(original_source)?,
            result: capture.clone(),
            result_context: result.context.clone(),
            mechanism,
            source_state: result.snapshot.coverage_state()?,
            observation,
            request_end,
            overflowed_backends,
        };
        if !answer.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(answer)
    }
}
