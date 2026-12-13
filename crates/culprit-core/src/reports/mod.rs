//! Typed operational, diagnostic, and archive report DTOs exported across CLI, MCP, and React UI.
pub mod blocking_report;
pub mod cached_plan_report;
pub mod index_configuration_report;
pub mod jobs_report;
pub mod maintenance_blocking_report;
pub mod maintenance_progress_report;
pub mod mssql;
pub mod page_server_read_report;
pub use mssql::page_wait_report;
pub mod provider_acquisition_report;
pub mod query_runtime_report;
pub mod query_wait_report;
pub mod replication_report;
pub mod retained_failure_report;
pub mod sections;
pub mod source_overhead_report;
pub mod statement_work_report;
