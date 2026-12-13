//! PostgreSQL and TimescaleDB telemetry observations, error intervals, and transaction metadata.

mod postgres_error_interval;
#[cfg(test)]
#[path = "retention/tests.rs"]
mod retention_tests;
pub(in crate::telemetry) mod transaction_metadata;

pub(crate) use culprit_postgres_knowledge::retention::oldest_retention_holders;
pub use postgres_error_interval::{PostgresErrorFrame, postgres_error_history_source, postgres_error_predecessor};
pub use transaction_metadata::{
    PostgresSubtransactionCache, PostgresTransactionMetadata, transaction_metadata_fits_source,
};
