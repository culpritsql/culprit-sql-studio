//! Typed operational, diagnostic, and archive report DTOs exported across CLI, MCP, and React UI.
pub mod blocking_report;
pub mod cached_plan_report;
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_model::reports::{compiler_admission_report, counter_ratio_report, runtime_distribution_report};
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_protocol::reports::{
    compilation_report, connection_outcome_report, current_request_work_report, query_store_statement_report,
    session_census_report, storage_report,
};
pub mod completed_spill_report;
pub mod incident_history_report;
pub mod index_configuration_report;
pub mod indexed_views_report;
pub mod instance_resource_report;
pub mod jobs_report;
pub mod maintenance_blocking_report;
pub mod maintenance_progress_report;
pub mod memory_clerk_report;
pub mod mssql;
pub mod page_server_read_report;
pub use mssql::page_wait_report;
pub mod performance_counter_report;
pub mod pool_settings_report;
pub mod provider_acquisition_report;
pub mod query_runtime_report;
pub mod query_wait_report;
pub mod replication_report;
pub mod retained_failure_report;
pub mod source_overhead_report;
pub mod statement_grant_report;
pub mod statement_work_report;
pub mod task_space_report;
pub mod tempdb_metadata_memory_report;
pub mod tuning_report;
pub mod wait_counter_report;
