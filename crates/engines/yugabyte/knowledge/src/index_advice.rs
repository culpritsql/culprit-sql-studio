//! Existing-index changes permitted by the admitted server and recorded definition.
use culprit_check_kit::index_remedy::{ExistingIndexAdvice, ExistingIndexChange};
use culprit_model::t;

pub fn modify_existing_index(change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
    if !change.index.is_disabled {
        return change.separate_index(|| t!("common.widen_index.yugabyte", index = &change.index.name));
    }
    change.restore(None, t!("common.bring_back.yugabyte", index = &change.index.name))
}
