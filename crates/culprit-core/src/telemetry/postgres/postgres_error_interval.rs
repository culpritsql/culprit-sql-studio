//! Bind the PostgreSQL error counter history to authenticated captures.
mod accessors;
mod frame;
mod history;

pub use culprit_postgres_knowledge::replication_errors::{
    PostgresErrorInterval, PostgresErrorReading, PostgresReplicationError, PostgresSubscriptionConflict,
};
pub use frame::PostgresErrorFrame;
pub use history::{postgres_error_history_source, postgres_error_predecessor};
