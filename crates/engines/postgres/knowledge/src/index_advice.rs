//! Existing-index changes permitted by the admitted server and recorded definition.
use culprit_check_kit::engine_policy::ForeignKeyWords;
use culprit_check_kit::index_remedy::{ExistingIndexAdvice, ExistingIndexChange};
use culprit_model::t;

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
    if change.index.may_be_building() {
        return change.restore(None, t!("common.bring_back.postgres_unseen", index = index));
    }
    use culprit_postgres_portable::advice_fragments as sql;
    let (action, summary) = if culprit_model::version_at_least(&change.server().version, [12, 0, 0]) {
        (sql::REINDEX_CONCURRENTLY, t!("common.bring_back.postgres", index = index))
    } else {
        (sql::REINDEX, t!("common.bring_back.postgres_not_concurrently", index = index))
    };
    let mut builder = culprit_model::AdviceSql::builder();
    builder
        .fragment(action)
        .qualified_object(
            &[&change.index.schema, index],
            &sql::ADVICE_SYNTAX,
            culprit_model::AdviceIdentifierQuote::Engine,
        )
        .fragment(sql::family::SEMICOLON);
    change.restore(Some(builder.build().into()), summary)
}
