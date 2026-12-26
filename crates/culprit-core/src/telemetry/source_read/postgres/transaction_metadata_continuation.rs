//! One independently adverse later original can owe one second metadata point, never an unbounded sampler.
use super::PostgresPrerequisite;
use crate::telemetry::{
    SourceReadAnswer, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion, SourceReadStageState,
    SourceReadStages,
};
use culprit_model::{ActivityKey, NativeIdentity};
use culprit_postgres_knowledge::transaction_metadata::{
    PostgresAnswer, TransactionMetadataAnswer, TransactionMetadataWait,
};
use culprit_postgres_portable::capture::PostgresQuestion;

impl SourceReadFocus {
    /// Both observations delegate to the same participant grammar and native reader.
    pub fn transaction_metadata_participant(
        &self,
    ) -> Option<(&ActivityKey, Option<&NativeIdentity>, TransactionMetadataWait)> {
        let SourceReadPrerequisite::Postgres(proof) = &self.prerequisite else { return None };
        (self.question == SourceReadQuestion::Postgres(proof.question())).then(|| proof.participant())
    }
}

pub(super) fn initial_answer(stages: &SourceReadStages) -> Option<(&PostgresPrerequisite, &TransactionMetadataAnswer)> {
    let stage = stages.get(SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata))?;
    let SourceReadPrerequisite::Postgres(proof) = &stage.focus.prerequisite else { return None };
    let SourceReadStageState::Answered { answer } = &stage.state else { return None };
    let SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(first)) = answer.as_ref() else {
        return None;
    };
    Some((proof, first))
}
