//! PostgreSQL and TimescaleDB provider incident classification and recovery checks.
use super::EngineId;

mod cleanup;
pub use cleanup::PostgresCleanupPin;
pub(in crate::telemetry) use cleanup::PostgresCleanupRoster;

pub(super) const ENGINE: EngineId = crate::engine_ids::POSTGRES;
