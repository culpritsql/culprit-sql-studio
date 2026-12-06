//! SQL Server and Azure SQL report views.

pub(super) use crate::analysis::support::source_coverage;
#[cfg(test)]
pub(super) use crate::telemetry::{
    CollectionStop, MssqlDatabaseFile, MssqlDatabaseFileProfile, NativeReadContext, ObservationReadContext,
    SourcePartition, StateSourceCoverage,
};
pub(super) use crate::telemetry::{StorageFileSizeBasis, StoragePopulation, StorageRead};

pub(crate) mod agent_jobs;
pub mod backup_history;
pub mod cache_entry_memory;
pub mod cdc;
pub(crate) mod change_capture;
pub mod change_feed;
pub(crate) mod cleanup_points;
pub mod columnstore_rowgroups;
pub mod compilation;
pub mod compiler_admission;
pub mod completed_spills;
pub mod database_properties;
pub(crate) mod file_summary;
pub mod full_text_populations;
pub mod hyperscale_log_components;
pub mod index_configuration;
pub mod indexed_views;
pub mod instance_resources;
pub mod managed_instance_resources;
pub mod memory_clerks;
pub mod memory_failures;
pub mod output_grant_retention;
pub mod page_server_reads;
pub mod page_waits;
pub mod performance_counters;
pub(crate) mod pool_operational_context;
pub mod pool_settings;
pub mod query_runtime_fragments;
pub mod query_store_definitions;
pub mod query_wait_fragments;
#[cfg(test)]
mod replication;
pub mod request_memory;
pub mod storage;
pub(crate) mod storage_files;
pub mod suspect_pages;
pub mod table_catalog;
pub mod table_full_text;
pub mod table_memory;
pub mod table_temporal;
pub mod task_space;
pub mod tempdb_metadata_memory;
pub mod tuning;
pub mod worker_starvation;
