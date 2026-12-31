//! What PostgreSQL's questions found.
use super::{PostgresQuestion, prerequisite::PostgresPrerequisite};
use crate::transaction_metadata::TransactionMetadataAnswer;
use culprit_model::i18n::Message;
use culprit_protocol::{
    NativeRecordIdentity,
    activity::{ActivityLock, RequestPoint, RequestSession},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

culprit_protocol::own_answers! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
    #[serde(tag = "kind", content = "answer", rename_all = "kebab-case", deny_unknown_fields)]
    pub enum PostgresAnswer to PostgresQuestion {
        TransactionMetadata(TransactionMetadataAnswer) => TransactionMetadata,
    }
    {
        fn came_too_late(&self) -> bool {
            let Self::TransactionMetadata(answer) = self;
            answer.came_too_late()
        }

        fn next_step(&self) -> Option<Message> {
            None
        }

        fn history(&self) -> Vec<Message> {
            let Self::TransactionMetadata(value) = self;
            crate::incident_history::transaction_metadata(value.observed_overflow_count())
        }

        fn without_capture(&self) -> Option<Message> {
            None
        }
    }
}

impl PostgresAnswer {
    /// Whether it is about the transaction that the proof names.
    pub fn belongs_to<N: RequestSession, L: ActivityLock>(
        &self,
        proof: &PostgresPrerequisite<RequestPoint<N, L>>,
    ) -> bool {
        let Self::TransactionMetadata(answer) = self;
        let (key, _, mechanism) = proof.participant();
        answer.mechanism == mechanism
            && matches!(&answer.basis.native_key, NativeRecordIdentity::Activity(original) if original == key)
    }
}

#[cfg(test)]
mod tests;
