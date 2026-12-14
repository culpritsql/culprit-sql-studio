//! PostgreSQL and TimescaleDB telemetry observations, error intervals, and transaction metadata.

mod postgres_error_interval;
#[cfg(test)]
#[path = "retention/tests.rs"]
mod retention_tests;
pub(in crate::telemetry) mod transaction_metadata;

pub use transaction_metadata::{
    PostgresSubtransactionCache, PostgresTransactionMetadata, transaction_metadata_fits_source,
};
