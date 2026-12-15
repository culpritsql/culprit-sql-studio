//! SQL Server and Azure SQL report views.

pub(super) use crate::telemetry::StorageRead;

pub(crate) mod agent_jobs;
pub mod backup_history;
pub mod cache_entry_memory;
pub mod columnstore_rowgroups;
pub(crate) mod commit_increases;
pub mod compilation;
#[cfg(test)]
mod compiler_admission {
    mod tests;
}
pub mod completed_spills;
pub mod configured_log_rates;
pub(crate) mod file_summary;
pub mod hyperscale_log_components;
pub mod index_configuration;
pub mod indexed_views;
pub mod instance_resources;
pub mod memory_clerks;
#[cfg(test)]
mod memory_failures {
    mod tests;
}
pub mod output_grant_retention;
pub mod page_server_reads;
pub mod page_waits;
pub mod performance_counters;
pub(crate) mod pool_operational_context;
pub mod pool_settings;
mod query_history;
pub mod query_runtime_fragments;
#[cfg(test)]
mod query_store_definitions {
    mod tests;
}
pub mod query_wait_fragments;
#[cfg(test)]
mod replication;
pub mod request_memory;
pub mod statement_grants;
pub mod storage;
pub mod suspect_pages;
pub mod table_catalog;
#[cfg(test)]
mod task_space {
    mod tests;
}
pub mod tempdb_metadata_memory;
pub mod tuning;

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
