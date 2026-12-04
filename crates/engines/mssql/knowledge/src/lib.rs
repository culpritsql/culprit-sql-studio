//! SQL Server's pure read declarations and native authority checks.

pub mod activity;
pub mod agent_jobs;
pub mod backup_history;
pub mod catalog;
pub mod columnstore_rowgroups;
pub mod declared_read;
pub mod last_actual_plans;
pub mod platform;
pub mod query_store;
pub mod read_sources;
pub mod replica;
pub mod replication;
pub mod resources;
pub mod row;
pub mod sql_time;
pub mod suspect_pages;

mod authority;
pub use authority::{AzureDatabaseAuthority, LocalDatabaseAuthority, SqlServerVersion};
