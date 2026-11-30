//! What is built on a report, adding no findings of its own: the dashboard, the index advisor, the digest for scheduled
//! jobs, the agent brief, drift between two databases, and the waits explained. Each follows the same evidence rules
//! as the checks.

pub(crate) mod advisor;
pub(crate) mod brief;
pub mod cleanup;
pub(crate) mod clickhouse;
pub mod commit_pipeline;
pub mod compiler_admission;
pub mod configured_log_rates;
pub mod connection_outcomes;
pub mod counter_ratios;
pub mod current_execution_profile;
pub mod current_request_work;
pub mod dashboard;
pub mod database_properties;
pub(crate) mod digest;
pub mod drift;
pub mod focused_blocking;
pub mod history_diff;
pub mod incident_history;
pub mod jobs;
pub mod maintenance;
pub mod maintenance_blocking;
pub mod maintenance_progress;
pub mod memory_failures;
mod memory_participants;
pub(crate) mod mssql;
pub(crate) mod mysql;
pub mod native_failures;
mod native_statistics;
pub mod output_grant_retention;
pub mod page_waits;
pub mod performance_counters;
pub(crate) mod plan_advice;
pub(crate) mod postgres;
pub mod provider_acquisition;
pub mod query_runtime_fragments;
pub mod query_wait_fragments;
pub mod readable_secondary_recovery;
pub mod replication;
pub mod request_memory;
pub mod runtime_distributions;
pub mod session_census;
pub mod session_memory;
pub mod source_overhead;
pub mod sql_lint;
pub mod statement_grants;
pub mod statement_work;
pub mod storage;
pub mod temporary_work;
pub mod tuning;
pub mod wait_counters;
pub mod waits;

pub(super) use crate::support::source_coverage;

pub use mssql::{
    backup_history, cache_entry_memory, cdc, change_feed, columnstore_rowgroups, compilation, completed_spills,
    full_text_populations, hyperscale_log_components, index_configuration, indexed_views, instance_resources,
    managed_instance_resources, memory_clerks, page_server_reads, pool_settings, query_store_definitions,
    suspect_pages, table_catalog, table_full_text, table_memory, table_temporal, task_space, tempdb_metadata_memory,
    worker_starvation,
};
pub use mysql::{galera, group_replication};
pub use postgres::transaction_metadata;
