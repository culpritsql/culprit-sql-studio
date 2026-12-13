//! SQL Server and Azure SQL report views.

pub(super) use crate::analysis::support::source_coverage;
pub(super) use crate::telemetry::StorageRead;
pub(super) use culprit_mssql::resources::{files::StorageFileSizeBasis, space::StoragePopulation};

pub(crate) mod agent_jobs;
pub mod backup_history;
pub mod cache_entry_memory;
pub(crate) mod cleanup_points;
pub mod columnstore_rowgroups;
pub mod compilation;
pub mod compiler_admission;
pub mod completed_spills;
pub(crate) mod file_summary;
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
pub mod suspect_pages;
pub mod table_catalog;
pub mod task_space;
pub mod tempdb_metadata_memory;
pub mod tuning;
pub mod worker_starvation;

/// Simulate a producer stamping the original SQL and matching digest without changing the ingress facts.
#[cfg(test)]
fn restore_raw_statement(payload: &mut culprit_model::plan::DefinitionPayload, raw: &str) {
    let culprit_model::plan::DefinitionPayload::Available { text, sha256, .. } = payload else {
        panic!("fixture requires an available statement")
    };
    assert_ne!(text.as_str(), raw, "fixture must exercise SQL redaction");
    *text = raw.into();
    *sha256 = culprit_model::Digest::sha256(raw.as_bytes());
}
