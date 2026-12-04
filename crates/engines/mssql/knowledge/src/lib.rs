//! SQL Server's pure read declarations and native authority checks.

pub mod agent_jobs;
pub mod backup_history;
pub mod columnstore_rowgroups;
pub mod declared_read;
pub mod suspect_pages;

mod authority;
pub use authority::{AzureDatabaseAuthority, LocalDatabaseAuthority, SqlServerVersion};
