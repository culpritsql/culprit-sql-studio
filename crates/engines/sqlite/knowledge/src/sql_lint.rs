//! Native DDL lint facts for the admitted engine.
use culprit_check_kit::sql_lint::SqlLintContribution;

pub static CONTRIBUTION: SqlLintContribution = SqlLintContribution {
    auto_generated_column_keywords: &[],
    volatile_default_functions: &["RANDOM"],
    type_aliases: &[],
    type_spec_aliases: &[],
    non_column_add_keywords: &[],
    alter_add_index_modifiers: &[],
    alter_add_index_keywords: &[],
    column_type_terminators: &[],
    transaction_begin_keywords: &["DEFERRED", "IMMEDIATE", "EXCLUSIVE"],
    supports_bare_column_type_alter: false,
    supports_modify_change_column: false,
    fk_trailing_keywords: &[],
    forbids_online_index_in_transaction: false,
    fix_refreshes_statistics: None,
    statement_rules: &[],
    alter_table_rules: &[],
};
