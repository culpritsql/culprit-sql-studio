//! Existing-index changes permitted by the admitted server and recorded definition.
use culprit_check_kit::engine_policy::ForeignKeyWords;
use culprit_check_kit::index_remedy::{ExistingIndexAdvice, ExistingIndexChange};
use culprit_model::{AdviceIdentifierQuote::Engine, AdviceSql, i18n::CatalogKey, t, version_at_least};
use culprit_postgres_portable::{
    PROFILE,
    advice_fragments::{self as sql, family},
    partitioned::PARTITIONED,
};

use crate::family::index_parts::PartsAdvice;

pub const FOREIGN_KEYS: ForeignKeyWords =
    ForeignKeyWords { concurrent_create: Some(concurrent_create), ..ForeignKeyWords::NONE };

fn concurrent_create() -> String {
    t!("check.unindexed_fk.fix.pattern_postgres")
}

/// What to know before somebody runs the statements that build the index of a partitioned table.
pub const PARTITIONED_INDEX: CatalogKey<'static> = culprit_model::catalog_key!("common.new_index.postgres_partitioned");

const PARTS: PartsAdvice = PartsAdvice { profile: &PROFILE, table: &PARTITIONED, rebuild: Some(rebuild) };

pub fn modify_existing_index(change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
    if !change.index.is_disabled {
        return change.separate_index(|| t!("common.widen_index.postgres", index = &change.index.name));
    }
    let index = &change.index.name;
    let version = &change.server().version;
    if let Some(complete) = PARTS.complete(change) {
        return complete;
    }
    if change.index.is_unfinished() {
        return change.restore(None, t!("common.bring_back.postgres_unseen", index = index));
    }
    let summary = if version_at_least(version, [12, 0, 0]) {
        t!("common.bring_back.postgres", index = index)
    } else {
        t!("common.bring_back.postgres_not_concurrently", index = index)
    };
    change.restore(Some(rebuild(&[&change.index.schema, index], version).into()), summary)
}

fn rebuild(index: &[&str; 2], server_version: &str) -> AdviceSql {
    let concurrently = version_at_least(server_version, [12, 0, 0]);
    let mut rebuild = AdviceSql::builder();
    rebuild
        .fragment(if concurrently { sql::REINDEX_CONCURRENTLY } else { sql::REINDEX })
        .qualified_object(index, &sql::ADVICE_SYNTAX, Engine)
        .fragment(family::SEMICOLON);
    rebuild.build()
}

#[cfg(test)]
mod tests;
