//! Bind the diagnostic source stage to PostgreSQL transaction metadata and its exact original receipts.
use super::PostgresAnswer;
use super::{Result, SourceReadFocus};
use crate::telemetry::source_read::{answer::response::SourceReadResponse, invalid};
use culprit_postgres_knowledge::transaction_metadata::TransactionMetadataAnswer;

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
    pub(super) fn transaction_metadata(self, focus: &SourceReadFocus) -> Result<TransactionMetadataAnswer> {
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
