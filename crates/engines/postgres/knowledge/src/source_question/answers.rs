//! What PostgreSQL's questions found.
use super::{PostgresQuestion, prerequisite::PostgresPrerequisite};
use crate::{subscription_writers::SubscriptionWritersAnswer, transaction_metadata::TransactionMetadataAnswer};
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
        SubscriptionWriters(SubscriptionWritersAnswer) => SubscriptionWriters,
    }
    {
        fn came_too_late(&self) -> bool {
            match self {
                Self::TransactionMetadata(answer) => answer.came_too_late(),
                Self::SubscriptionWriters(_) => false,
            }
        }

        fn next_step(&self) -> Option<Message> {
            None
        }

        fn history(&self) -> Vec<Message> {
            match self {
                Self::TransactionMetadata(value) => {
                    crate::incident_history::transaction_metadata(value.observed_overflow_count())
                }
                Self::SubscriptionWriters(answer) => answer.words(),
            }
        }

        fn without_capture(&self) -> Option<Message> {
            None
        }
    }
}

impl PostgresAnswer {
    /// Whether it is about the transaction or the subscription that the proof names.
    pub fn belongs_to<N: RequestSession, L: ActivityLock>(
        &self,
        proof: &PostgresPrerequisite<RequestPoint<N, L>>,
    ) -> bool {
        match self {
            Self::TransactionMetadata(answer) => proof.participant().is_some_and(|(key, _, mechanism)| {
                answer.mechanism == mechanism
                    && matches!(&answer.basis.native_key, NativeRecordIdentity::Activity(original) if original == key)
            }),
            Self::SubscriptionWriters(answer) => proof.stopped_subscription() == Some(&answer.writers.subscription),
        }
    }
}

#[cfg(test)]
mod tests;
