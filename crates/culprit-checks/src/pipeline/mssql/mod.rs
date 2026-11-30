//! SQL Server and Azure SQL operational report preparation.

pub(super) use super::{Snapshot, admit_explanation, recorded_operational};

pub(crate) mod change_capture;
pub(crate) mod compilation;
pub(crate) mod completed_spills;
pub(crate) mod full_text_populations;
pub(crate) mod hyperscale_log_components;
pub(crate) mod index_configuration;
pub(crate) mod indexed_views;
pub(crate) mod instance_resources;
pub(crate) mod managed_instance_resources;
pub(crate) mod memory_clerks;
pub(crate) mod numa_nodes;
pub(crate) mod page_server_reads;
pub(crate) mod pool_settings;
pub(crate) mod suspect_pages;
pub(crate) mod table_full_text;
pub(crate) mod table_memory;
pub(crate) mod table_temporal;
pub(crate) mod tempdb_metadata_memory;
