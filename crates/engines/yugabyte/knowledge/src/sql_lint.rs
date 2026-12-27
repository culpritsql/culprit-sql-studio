//! Native DDL lint facts for the admitted engine.
use culprit_check_kit::sql_lint::SqlLintContribution;
use family_knowledge::sql_lint::{
    AUTO_GENERATED_COLUMN_KEYWORDS, NON_COLUMN_ADD_KEYWORDS, TRANSACTION_BEGIN_KEYWORDS, TYPE_ALIASES,
    TYPE_SPEC_ALIASES, VOLATILE_DEFAULT_FUNCTIONS, vacuum_refreshes_statistics,
};

pub static CONTRIBUTION: SqlLintContribution = SqlLintContribution {
    auto_generated_column_keywords: AUTO_GENERATED_COLUMN_KEYWORDS,
    volatile_default_functions: VOLATILE_DEFAULT_FUNCTIONS,
    type_aliases: TYPE_ALIASES,
    type_spec_aliases: TYPE_SPEC_ALIASES,
    non_column_add_keywords: NON_COLUMN_ADD_KEYWORDS,
    alter_add_index_modifiers: &[],
    alter_add_index_keywords: &[],
    column_type_terminators: &[],
    transaction_begin_keywords: TRANSACTION_BEGIN_KEYWORDS,
    supports_bare_column_type_alter: false,
    supports_modify_change_column: false,
    fk_trailing_keywords: &[],
    forbids_online_index_in_transaction: false,
    fix_refreshes_statistics: Some(vacuum_refreshes_statistics),
    statement_rules: &[],
    alter_table_rules: &[],
};
