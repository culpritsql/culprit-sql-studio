//! Index costs and changes permitted by the recorded server and definition.
use culprit_check_kit::index_remedy::{ExistingIndexAdvice, ExistingIndexChange};
use culprit_model::{catalog_key, i18n::CatalogKey, t};
use culprit_yugabyte_portable::{PARTITIONED_TABLE_KIND, PROFILE, partitioned::PARTITIONED};

use crate::family::index_parts::PartsAdvice;

/// What to know before somebody builds an index on a table of this kind.
pub fn new_index_cost(table_kind: Option<&str>) -> CatalogKey<'static> {
    match table_kind {
        Some(PARTITIONED_TABLE_KIND) => catalog_key!("common.new_index.yugabyte_partitioned"),
        _ => catalog_key!("common.new_index.ysql_cost"),
    }
}

/// `REINDEX` isn't supported.
const PARTS: PartsAdvice = PartsAdvice { profile: &PROFILE, table: &PARTITIONED, rebuild: None };

pub fn modify_existing_index(change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
    if !change.index.is_disabled {
        return change.separate_index(|| t!("common.widen_index.yugabyte", index = &change.index.name));
    }
    if let Some(complete) = PARTS.complete(change) {
        return complete;
    }
    change.restore(None, t!("common.bring_back.yugabyte", index = &change.index.name))
}

#[cfg(test)]
mod tests;
