//! SQL Server and Azure SQL report views.

#[cfg(test)]
mod backup_history {
    mod tests;
}
pub mod cache_entry_memory;
#[cfg(test)]
mod columnstore_rowgroups {
    mod tests;
}
pub(crate) mod commit_increases;
pub mod compilation;
#[cfg(test)]
mod compiler_admission {
    mod tests;
}
#[cfg(test)]
pub(crate) mod completed_spills {
    pub(crate) mod tests;
}
#[cfg(test)]
mod configured_log_rates {
    mod tests;
}
#[cfg(test)]
mod file_summary {
    mod tests;
}
#[cfg(test)]
mod hyperscale_log_components {
    mod tests;
}
#[cfg(test)]
mod index_configuration {
    mod tests;
}
#[cfg(test)]
mod indexed_views {
    mod tests;
}
#[cfg(test)]
mod instance_resources {
    mod schedulers {
        mod tests;
    }
}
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
#[cfg(test)]
mod page_server_reads {
    mod tests;
}
pub mod page_waits;
#[cfg(test)]
mod performance_counters {
    mod tests;
}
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
#[cfg(test)]
mod request_memory {
    mod tests;
}
pub mod statement_grants;
#[cfg(test)]
pub(crate) mod storage {
    pub(crate) mod tests;
    mod tempdb_log {
        mod tests;
    }
}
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
