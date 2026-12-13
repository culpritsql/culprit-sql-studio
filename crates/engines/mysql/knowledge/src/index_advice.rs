//! Index visibility follows the product recorded on the admitted server.
use culprit_check_kit::index_remedy::{ExistingIndexAdvice, ExistingIndexChange};
use culprit_model::{AdviceIdentifierQuote, AdviceSql, IndexVisibility, t};
use culprit_mysql_portable::{PROFILE, advice_fragments as sql};

pub fn modify_existing_index(change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
    let index = change.index;
    if !index.is_disabled {
        return change
            .separate_index(|| t!("common.widen_index.no_include", engine = PROFILE.server_name(change.server())));
    }

    let product = change.admitted_server().product_descriptor().unwrap_or(&culprit_mysql_portable::PRIMARY_PRODUCT);
    let (visibility, summary) = match product.index_visibility.unwrap_or(IndexVisibility::Invisible) {
        IndexVisibility::Ignored => (sql::INDEX_NOT_IGNORED, t!("common.bring_back.mariadb", index = &index.name)),
        IndexVisibility::Invisible => (sql::INDEX_VISIBLE, t!("common.bring_back.mysql", index = &index.name)),
    };
    let mut statement = table_statement(sql::ALTER_TABLE, &index.schema, &index.table);
    statement
        .fragment(sql::RESTORE_INDEX)
        .schema_object(&index.name, AdviceIdentifierQuote::Engine)
        .fragment(visibility);
    change.restore(Some(statement.build().into()), summary)
}

pub(super) fn table_statement(
    command: culprit_model::AdviceFragment,
    schema: &str,
    table: &str,
) -> culprit_model::AdviceSqlBuilder {
    let mut statement = AdviceSql::builder();
    statement.fragment(command).qualified_relation(
        &[schema, table],
        &sql::ADVICE_SYNTAX,
        PROFILE.grammar(),
        PROFILE.plan.plan_ident_keep_parts,
        AdviceIdentifierQuote::Engine,
    );
    statement
}
