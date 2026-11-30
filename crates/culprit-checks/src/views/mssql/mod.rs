//! SQL Server and Azure SQL report views.

pub(super) use crate::support::source_coverage;
pub(super) use culprit_core::telemetry::*;

pub(crate) mod agent_jobs;
pub mod backup_history;
pub mod cache_entry_memory;
pub mod cdc;
pub(crate) mod change_capture;
pub mod change_feed;
pub(crate) mod cleanup_points;
pub mod columnstore_rowgroups;
pub(crate) mod commit_pipeline;
pub mod compilation;
pub mod completed_spills;
pub(crate) mod file_summary;
pub mod full_text_populations;
pub mod hyperscale_log_components;
pub mod index_configuration;
pub mod indexed_views;
pub mod instance_resources;
pub mod managed_instance_resources;
pub mod memory_clerks;
pub mod page_server_reads;
pub(crate) mod pool_operational_context;
pub mod pool_settings;
pub mod query_store_definitions;
pub(crate) mod storage_files;
pub mod suspect_pages;
pub mod table_catalog;
pub mod table_full_text;
pub mod table_memory;
pub mod table_temporal;
pub mod task_space;
pub mod tempdb_metadata_memory;
pub mod worker_starvation;
