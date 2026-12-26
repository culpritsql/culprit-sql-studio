//! Existing-index changes permitted by the admitted server and recorded definition.
use culprit_check_kit::engine_policy::ForeignKeyWords;
use culprit_check_kit::index_remedy::{ExistingIndexAdvice, ExistingIndexChange};
use culprit_model::{IndexState, t};

use crate::index_parts;

pub const FOREIGN_KEYS: ForeignKeyWords =
    ForeignKeyWords { concurrent_create: Some(concurrent_create), ..ForeignKeyWords::NONE };

fn concurrent_create() -> String {
    t!("check.unindexed_fk.fix.pattern_postgres")
}

pub fn modify_existing_index(change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
    if !change.index.is_disabled {
        return change.separate_index(|| t!("common.widen_index.postgres", index = &change.index.name));
    }
    let index = &change.index.name;
    let version = &change.server().version;
    if change.index.state == Some(IndexState::Incomplete) {
        let missing = change.index.missing_parts.as_ref();
        let sql = missing.and_then(|missing| index_parts::finish(change.index, missing, version));
        return change.restore(sql.map(Into::into), index_parts::how_to_finish(change.index, missing));
    }
    if change.index.is_unfinished() {
        return change.restore(None, t!("common.bring_back.postgres_unseen", index = index));
    }
    let summary = if culprit_model::version_at_least(version, [12, 0, 0]) {
        t!("common.bring_back.postgres", index = index)
    } else {
        t!("common.bring_back.postgres_not_concurrently", index = index)
    };
    change.restore(Some(index_parts::rebuild(&[&change.index.schema, index], version).into()), summary)
}
