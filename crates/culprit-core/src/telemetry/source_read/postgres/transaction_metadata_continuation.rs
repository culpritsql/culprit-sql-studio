//! One independently adverse later original can owe one second metadata point, never an unbounded sampler.
use crate::telemetry::{SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion};
use culprit_model::{ActivityKey, NativeIdentity};
use culprit_postgres_knowledge::transaction_metadata::TransactionMetadataWait;

impl SourceReadFocus {
    /// Both observations delegate to the same participant grammar and native reader.
    pub fn transaction_metadata_participant(
        &self,
    ) -> Option<(&ActivityKey, Option<&NativeIdentity>, TransactionMetadataWait)> {
        let SourceReadPrerequisite::Postgres(proof) = &self.prerequisite else { return None };
        (self.question == SourceReadQuestion::Postgres(proof.question())).then(|| proof.participant())
    }
}
