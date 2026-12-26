use crate::telemetry::ActivityObservation;

mod followups;
mod transaction_metadata;
mod transaction_metadata_continuation;

pub type TransactionMetadataContinuation =
    culprit_postgres_knowledge::transaction_metadata::continuation::TransactionMetadataContinuation<
        ActivityObservation,
    >;

pub type PostgresPrerequisite =
    culprit_postgres_knowledge::transaction_metadata::prerequisite::PostgresPrerequisite<ActivityObservation>;
