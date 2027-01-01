//! Native index metadata and usage remain separate from app display strings and inferred reset clocks.
use culprit_model::{Counter, Result, catalog::CatalogExpression, plan::digest, time::valid_reset};
use culprit_mssql_portable::plan::{MssqlCatalogIndexColumn, MssqlObjectIdentity};
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;
mod changes;
mod columnstore;
mod configuration;
pub mod configuration_report;
mod indexed_views;
pub mod indexed_views_report;
pub use columnstore::*;
pub use configuration::*;
pub use indexed_views::*;
pub const MAX_MSSQL_INDEX_COLUMNS: usize = 1024;

pub use culprit_mssql_portable::reports::catalog::{MssqlIndexUsage, MssqlIndexUsageCounters};
fn valid_usage(usage: &MssqlIndexUsageCounters) -> bool {
    let counters = [usage.user_seeks, usage.user_scans, usage.user_lookups, usage.user_updates];
    let times = [
        &usage.last_user_seek_without_offset,
        &usage.last_user_scan_without_offset,
        &usage.last_user_lookup_without_offset,
        &usage.last_user_update_without_offset,
    ];
    // A present row can lack a counter whose value couldn't be read. An absent row has none.
    counters.into_iter().all(|value| usage.row_present || value.is_none())
        && times.into_iter().flatten().all(|at| culprit_model::time::valid_local_time(at))
        && (usage.row_present || times.into_iter().all(Option::is_none))
        && valid_reset(&usage.reset)
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlIndexSnapshot {
    pub parent_kind: MssqlIndexParentKind,
    pub parent_object: MssqlObjectIdentity,
    pub parent_schema: String,
    pub parent_name: String,
    pub index_id: u32,
    pub name: String,
    pub parent_modified_without_offset: String,
    pub type_code: u32,
    pub native_type: String,
    #[serde(deserialize_with = "configuration::required_nullable")]
    pub parent_memory_optimized: Option<bool>,
    pub unique: bool,
    pub primary_key: bool,
    pub disabled: bool,
    pub columns: Vec<MssqlCatalogIndexColumn>,
    pub columnstore: Option<Box<MssqlColumnstoreConfiguration>>,
    #[serde(deserialize_with = "configuration::required_nullable")]
    pub configuration: Option<Box<MssqlIndexConfiguration>>,
    pub filter: Option<CatalogExpression>,
    pub reserved_bytes: Option<Counter>,
    pub usage: MssqlIndexUsage,
}
impl MssqlIndexSnapshot {
    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.parent_kind, &self.parent_object, self.index_id))
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub fn redact(&mut self, grammar: &culprit_model::GrammarProfile) {
        if let Some(filter) = &mut self.filter {
            filter.redact(grammar);
        }
    }
    /// The statement sets the sizes aside before it lists the indexes, and the server has a size for each of these, also if
    /// the table is empty. A disabled index has no storage, one of a memory-optimized table has none there, and an XML or a
    /// spatial index has it under the number of another object.
    pub(crate) fn came_after_the_sizes(&self) -> bool {
        self.reserved_bytes.is_none()
            && !self.disabled
            && self.parent_memory_optimized != Some(true)
            && matches!(self.type_code, 1 | 2 | 5 | 6)
    }
    pub fn is_valid(&self) -> bool {
        let mut ordinals = std::collections::BTreeSet::new();
        let mut keys = std::collections::BTreeSet::new();
        self.parent_object.is_valid()
            && match self.parent_kind {
                MssqlIndexParentKind::Table => self.parent_memory_optimized.is_some(),
                MssqlIndexParentKind::IndexedView => {
                    self.parent_memory_optimized.is_none()
                        && self.filter.is_none()
                        && matches!(self.type_code, 1 | 2)
                        && !self.primary_key
                        && (self.type_code != 1 || self.unique)
                }
            }
            && self.index_id > 0
            && self.type_code > 0
            && [&self.parent_schema, &self.parent_name, &self.name, &self.native_type]
                .into_iter()
                .all(|name| !name.is_empty() && name.len() <= 2048)
            && culprit_model::time::valid_local_time(&self.parent_modified_without_offset)
            && self.columns.len() <= MAX_MSSQL_INDEX_COLUMNS
            && self.columns.iter().all(|column| {
                column.column_id > 0
                    && column.index_column_id > 0
                    && !column.name.is_empty()
                    && column.name.len() <= 2048
                    && ordinals.insert(column.index_column_id)
                    && (column.key_ordinal == 0 || (!column.included && keys.insert(column.key_ordinal)))
            })
            && (matches!(self.type_code, 5 | 6) == self.columnstore.is_some())
            && self.columnstore.as_ref().is_none_or(|configuration| configuration.is_valid_for(self))
            && self.configuration.as_ref().is_none_or(|configuration| configuration.is_valid_for(self))
            && self.filter.as_ref().is_none_or(CatalogExpression::is_valid)
            && match &self.usage {
                MssqlIndexUsage::Observed(usage) => {
                    self.parent_memory_optimized != Some(true) && self.type_code != 4 && valid_usage(usage)
                }
                MssqlIndexUsage::NotApplicable => self.parent_memory_optimized == Some(true) || self.type_code == 4,
                MssqlIndexUsage::NotCollected => true,
            }
    }
}

#[cfg(test)]
mod tests;
