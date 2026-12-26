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
#[cfg(test)]
mod configured_log_rates {
    mod tests;
}
pub(crate) mod file_summary;
#[cfg(test)]
mod hyperscale_log_components {
    mod tests;
}
pub mod index_configuration;
pub mod indexed_views;
pub mod instance_resources;
pub mod labelled;
#[cfg(test)]
mod memory_clerks {
    mod tests;
}
#[cfg(test)]
mod memory_failures {
    mod tests;
}
pub mod output_grant_retention;
pub mod page_server_reads;
pub mod page_waits;
pub mod performance_counters;
#[cfg(test)]
mod pool_settings {
    mod tests;
}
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
#[cfg(test)]
pub(crate) mod suspect_pages {
    pub(crate) mod tests;
}
pub mod table_catalog;
#[cfg(test)]
mod tempdb_metadata_memory {
    mod tests;
}
pub mod tuning;
