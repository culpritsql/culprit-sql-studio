//! PostgreSQL and TimescaleDB telemetry observations, error intervals, and transaction metadata.
use super::*;

mod postgres_error_interval;
#[cfg(test)]
#[path = "retention/tests.rs"]
mod retention_tests;
mod sources;
pub(in crate::telemetry) mod transaction_metadata;

pub(crate) use culprit_postgres_knowledge::retention::oldest_retention_holders;
pub use culprit_postgres_knowledge::retention::{
    CLEANUP_SLOT_ATTENTION_XIDS, CleanupHorizon, MAX_RETENTION_HOLDERS, RetentionCoverage, RetentionHorizon,
    RetentionObservation, RetentionQueryContext, RetentionQueryRelationship, RetentionSnapshot,
    RetentionSourceCoverage, RetentionTransactionContext,
};
pub use postgres_error_interval::{
    PostgresErrorFrame, PostgresErrorInterval, PostgresErrorReading, PostgresReplicationError,
    PostgresSubscriptionConflict, postgres_error_history_source, postgres_error_predecessor,
};
pub use sources::{
    POSTGRES_CLEANUP_SOURCE, POSTGRES_INDEXES_SOURCE, POSTGRES_INSTANCE_STATE_SOURCE,
    POSTGRES_OPERATIONAL_STATE_SOURCE, POSTGRES_REPLICATION_SOURCE, POSTGRES_SEQUENCES_SOURCE,
    POSTGRES_SETTINGS_SOURCE, POSTGRES_STATEMENT_COUNTERS_SOURCE, POSTGRES_STATEMENT_DEFINITIONS_SOURCE,
    POSTGRES_TABLES_SOURCE,
};
pub(crate) use transaction_metadata::redact_transaction_metadata;
#[cfg(test)]
pub(super) use transaction_metadata::tests;
pub use transaction_metadata::{
    MAX_TRANSACTION_METADATA_BACKENDS, MAX_TRANSACTION_METADATA_RETAINERS, POSTGRES_TRANSACTION_METADATA_SOURCE,
    PostgresSlruChange, PostgresSlruChangeGap, PostgresSlruCounterChange, PostgresSlruCounters, PostgresSlruKind,
    PostgresSubtransactionCache, PostgresTransactionMetadata, TransactionMetadataReport, TransactionMetadataWait,
    transaction_metadata_fits_source,
};
