//! What is built on a report, adding no findings of its own: the dashboard, the index advisor, the digest for scheduled
//! jobs, the agent brief, drift between two databases, and the waits explained. Each follows the same evidence rules
//! as the checks.

pub(crate) mod advisor;
pub(crate) mod brief;
pub mod cleanup;
pub(crate) mod clickhouse;
pub mod commit_pipeline;
pub mod connection_outcomes;
pub mod counter_ratios;
pub mod current_execution_profile;
pub mod current_request_work;
pub mod dashboard;
pub(crate) mod digest;
pub mod drift;
pub mod focused_blocking;
pub mod history_diff;
pub mod incident_history;
mod index_definition;
pub mod jobs;
pub mod maintenance;
pub mod maintenance_blocking;
pub mod maintenance_progress;
pub(crate) mod memory_participants;
pub(crate) mod mssql;
pub(crate) mod mysql;
pub mod native_failures;
pub(crate) mod native_statistics;
pub(crate) mod plan_advice;
pub(crate) mod postgres;
pub mod provider_acquisition;
pub mod readable_secondary_recovery;
pub mod replication;
pub mod runtime_distributions;
pub mod session_census;
pub mod source_overhead;
pub mod sql_lint;
pub mod statement_grants;
pub mod statement_work;
pub mod temporary_work;
pub mod wait_counters;
pub mod waits;
pub(crate) mod yugabyte;

pub(super) use crate::analysis::support::source_coverage;

pub use mssql::{
    backup_history, cache_entry_memory, cdc, change_feed, columnstore_rowgroups, compilation, compiler_admission,
    completed_spills, configured_log_rates, database_properties, full_text_populations, hyperscale_log_components,
    index_configuration, indexed_views, instance_resources, managed_instance_resources, memory_clerks, memory_failures,
    output_grant_retention, page_server_reads, page_waits, performance_counters, pool_settings,
    query_runtime_fragments, query_store_definitions, query_wait_fragments, request_memory, storage, suspect_pages,
    table_catalog, table_full_text, table_memory, table_temporal, task_space, tempdb_metadata_memory, tuning,
    worker_starvation,
};
pub use mysql::{galera, group_replication, session_memory};
pub use postgres::transaction_metadata;
