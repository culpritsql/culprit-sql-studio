//! PostgreSQL and TimescaleDB telemetry observations, error intervals, and transaction metadata.
use super::*;

mod postgres_error_interval;
pub(in crate::telemetry) mod retention;
mod sources;
pub(in crate::telemetry) mod transaction_metadata;

pub use postgres_error_interval::*;
pub use retention::*;
pub use sources::*;
pub use transaction_metadata::*;

pub(in crate::telemetry) fn supports_database_replication_acquisition(engine: crate::EngineId) -> bool {
    engine == crate::engine_ids::POSTGRES
}
