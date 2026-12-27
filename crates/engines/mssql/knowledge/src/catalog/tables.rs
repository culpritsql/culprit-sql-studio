//! Native table metadata and approximate partition counters, without reading application rows.
pub mod full_text_report;
pub use full_text_report::{TableFullTextEntry, TableFullTextReport};

pub mod temporal_report;
pub use temporal_report::{TableTemporalEntry, TableTemporalField, TableTemporalReport};

use super::indexes::MssqlIndexConfiguration;
use culprit_model::Counter;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use ts_rs::TS;
mod full_text;
pub use full_text::*;
mod index_operations;
pub use index_operations::MssqlTableIndexOperation;
mod storage_configuration;
pub use storage_configuration::*;
mod temporal_configuration;
pub use temporal_configuration::*;

/// Receipt coordinates supplied by the host after verifying the original catalog read.
pub struct TableCatalogOriginal<'a> {
    pub context: &'a NativeReadContext,
    pub native_rows: u32,
    pub read_complete: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlTableSizeSource {
    PartitionStatistics,
    CatalogAllocations,
    Unavailable,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlTableSnapshot {
    pub identity: MssqlObjectIdentity,
    pub schema: String,
    pub name: String,
    pub modified_without_offset: String,
    /// SQL Server's approximate row count, not COUNT(*) and not a cumulative counter.
    pub estimated_rows: Option<Counter>,
    pub reserved_bytes: Option<Counter>,
    pub data_bytes: Option<Counter>,
    pub index_bytes: Option<Counter>,
    pub in_row_bytes: Option<Counter>,
    pub lob_bytes: Option<Counter>,
    pub row_overflow_bytes: Option<Counter>,
    pub has_primary_key: Option<bool>,
    pub is_heap: Option<bool>,
    pub size_source: MssqlTableSizeSource,
    pub full_text: MssqlTableFullText,
    #[serde(deserialize_with = "required_nullable")]
    pub heap_configuration: Option<Box<MssqlIndexConfiguration>>,
    pub storage_configuration: MssqlTableStorageConfiguration,
    pub temporal_configuration: MssqlTableTemporalConfiguration,
    /// Current native table enrollment only, not CDC processing progress or retained change history.
    #[serde(deserialize_with = "required_nullable")]
    pub tracked_by_cdc: Option<bool>,
    pub index_operation: MssqlTableIndexOperation,
}

fn required_nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    reader: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::<T>::deserialize(reader)
}
impl MssqlTableSnapshot {
    pub fn is_valid(&self) -> bool {
        let sizes = [
            self.reserved_bytes,
            self.data_bytes,
            self.index_bytes,
            self.in_row_bytes,
            self.lob_bytes,
            self.row_overflow_bytes,
        ];
        self.identity.is_valid()
            && self.full_text.is_valid()
            && self.heap_configuration.as_ref().is_none_or(|configuration| configuration.is_valid_for_heap(self))
            && self.storage_configuration.is_valid()
            && self.temporal_configuration.is_valid()
            && self.index_operation.is_valid()
            && self.temporal_configuration.history_table_id != Some(self.identity.object_id)
            && (self.storage_configuration.memory_optimized != Some(true)
                || self.estimated_rows.is_none() && sizes.iter().all(Option::is_none))
            && [&self.schema, &self.name].into_iter().all(|name| !name.is_empty() && name.len() <= 2048)
            && culprit_model::time::valid_local_time(&self.modified_without_offset)
            && (self.size_source != MssqlTableSizeSource::Unavailable || sizes.iter().all(Option::is_none))
    }
}
