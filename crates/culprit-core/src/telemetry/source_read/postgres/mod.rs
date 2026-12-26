use crate::telemetry::ActivityObservation;

pub type TransactionMetadataContinuation =
    culprit_postgres_knowledge::transaction_metadata::continuation::TransactionMetadataContinuation<
        ActivityObservation,
    >;

pub type PostgresPrerequisite =
    culprit_postgres_knowledge::transaction_metadata::prerequisite::PostgresPrerequisite<ActivityObservation>;
