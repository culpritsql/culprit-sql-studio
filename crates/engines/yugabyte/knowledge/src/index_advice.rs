//! Index costs and changes permitted by the recorded server and definition.
use culprit_check_kit::index_remedy::{ExistingIndexAdvice, ExistingIndexChange};
use culprit_model::t;

pub const NEW_INDEX_COST: culprit_model::i18n::CatalogKey<'static> =
    culprit_model::catalog_key!("common.new_index.ysql_cost");

pub fn modify_existing_index(change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
    if !change.index.is_disabled {
        return change.separate_index(|| t!("common.widen_index.yugabyte", index = &change.index.name));
    }
    change.restore(None, t!("common.bring_back.yugabyte", index = &change.index.name))
}
