//! Bind the diagnostic source stage to PostgreSQL transaction metadata and its exact original receipts.
use super::{
    CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, ExportedRecord, PostgresAnswer, Result,
    SourceReadFocus, SourceReadQuestion,
};
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    DiagnosticFocus, DiagnosticInvestigationIntent, SnapshotCaptureHeader, SourceObservation, SourceReadAnswer,
    SourceReadExecutionScope, SourceReadStageState, TelemetryRecord, transaction_metadata_fits_source,
};
pub use culprit_postgres_knowledge::transaction_metadata::TransactionMetadataAnswer;
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::SourceReadHeader;

impl SourceReadFocus {
    /// Bind one PostgreSQL result to the original observed request and source capture.
    /// Call `focus.transaction_metadata_answer(...)` in place of `TransactionMetadataAnswer::from_originals(focus, ...)`.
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
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { focus_key, execution: result_context })),
            scope: Some(_),
        } = &source.observation
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if source.observation.source_read_question()
            != Some(SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let execution = SourceReadExecutionScope::from_context(self.question, result_context)?;
        if self.question != SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata)
            || !self.matches_basis(original_source, original, &execution)
            || !source.partition_is_consistent()
            || !source.observation.covers_request()
            || *focus_key != self.key()?
            || !capture.is_valid()
            || capture.capture == self.basis.capture
            || source.captured_range()?.scope_id != capture.source_scope_id
            || snapshot.records as usize != rows.len()
            || rows.len() > 1
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let mut observation = None;
        let mut request_end = None;
        let mut overflowed_backends = vec![];
        if let Some((reference, row)) = rows.first() {
            reference.validate_canonical_record(source, &row.record)?;
            let TelemetryRecord::Operational(crate::Observation {
                body:
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                        crate::facts::PostgresFact::PostgresTransactionMetadata(point),
                    )),
                ..
            }) = &row.record
            else {
                return Err(culprit_model::locate_error!(invalid()));
            };
            if reference.capture_ref() != *capture
                || reference.capture != row.capture
                || reference.row_ordinal != 0
                || reference.batch_id != row.batch_id
                || reference.payload_sha256 != row.payload_sha256()?
                || !transaction_metadata_fits_source(point, source)
                || point.focus != *key
            {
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
            result_context: result_context.as_ref().clone(),
            mechanism,
            source_state: snapshot.coverage_state()?,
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
impl DiagnosticEpisode {
    pub fn complete_transaction_metadata_read(
        &self,
        intent: &DiagnosticInvestigationIntent,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<Self> {
        let DiagnosticFocus::SourceRead { focus } = &intent.focus else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if !self.is_valid()
            || !self.needs_question(&intent.focus)
            || !intent.matches_episode(self)
            || !intent.matches_result_source(source)
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let answer = focus.transaction_metadata_answer(original_source, original, source, capture, rows)?;
        self.transition_source_read(
            focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(Box::new(answer)))),
            },
        )
    }
}
