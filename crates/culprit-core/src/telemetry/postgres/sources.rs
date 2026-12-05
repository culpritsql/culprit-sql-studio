//! Canonical PostgreSQL telemetry source identifiers.

pub const POSTGRES_CLEANUP_SOURCE: &str = "postgres-cleanup";
pub const POSTGRES_SEQUENCES_SOURCE: &str = "postgres-sequences";
pub const POSTGRES_OPERATIONAL_STATE_SOURCE: &str = "postgres-operational-state";
pub const POSTGRES_INSTANCE_STATE_SOURCE: &str = "postgres-instance-state";
pub use culprit_postgres_knowledge::replication::SOURCE as POSTGRES_REPLICATION_SOURCE;
pub const POSTGRES_STATEMENT_COUNTERS_SOURCE: &str = "postgres-statement-counters";
pub const POSTGRES_STATEMENT_DEFINITIONS_SOURCE: &str = "postgres-statement-definitions";
pub const POSTGRES_SETTINGS_SOURCE: &str = "postgres-settings";
pub const POSTGRES_TABLES_SOURCE: &str = "postgres-tables";
pub const POSTGRES_INDEXES_SOURCE: &str = "postgres-indexes";
