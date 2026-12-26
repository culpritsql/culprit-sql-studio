//! Bind the diagnostic source stage to PostgreSQL transaction metadata and its exact original receipts.
use super::PostgresPrerequisite;
use crate::telemetry::source_read::{IncidentJournal, Result, answer::response::SourceReadResponse, invalid};
use culprit_model::locate_error;
use culprit_postgres_knowledge::transaction_metadata::{PostgresAnswer, TransactionMetadataAnswer};
use culprit_protocol::own_followups::OwnAnswer;

impl OwnAnswer<IncidentJournal> for PostgresAnswer {
    type Proof = PostgresPrerequisite;

    fn matches_participant(&self, proof: &PostgresPrerequisite) -> bool {
        self.belongs_to(proof)
    }

    fn verify_reopened(&self, proof: &PostgresPrerequisite, response: SourceReadResponse<'_>, _: bool) -> Result<()> {
        let Self::TransactionMetadata(answer) = self;
        let matches = if response.rows.missing_singleton() {
            answer.observation.is_some()
        } else {
            response.transaction_metadata(proof)? == **answer
        };
        matches.then_some(()).ok_or_else(|| locate_error!(invalid()))
    }
}

impl SourceReadResponse<'_> {
    pub(super) fn transaction_metadata(self, proof: &PostgresPrerequisite) -> Result<TransactionMetadataAnswer> {
        let (key, _, mechanism) = proof.participant();
        let sample = self
            .optional_point()?
            .map(|(receipt, row)| {
                row.transaction_metadata_point(self.rows.source())
                    .map(|point| (receipt, point))
                    .ok_or_else(|| locate_error!(invalid()))
            })
            .transpose()?;
        TransactionMetadataAnswer::from_observation(self.receipts, key, mechanism, sample)
    }
}
