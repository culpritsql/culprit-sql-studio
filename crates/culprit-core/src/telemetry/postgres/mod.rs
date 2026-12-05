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
pub use postgres_error_interval::*;
pub use sources::*;
pub use transaction_metadata::*;

pub(in crate::telemetry) fn supports_database_replication_acquisition(engine: crate::EngineId) -> bool {
    engine == crate::engine_ids::POSTGRES
}
