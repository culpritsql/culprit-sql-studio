//! Native DDL lint facts for the admitted engine.
use culprit_check_kit::sql_lint::SqlLintContribution;

pub static CONTRIBUTION: SqlLintContribution = SqlLintContribution {
    volatile_default_functions: &["RANDOM"],
    transaction_begin_keywords: &["DEFERRED", "IMMEDIATE", "EXCLUSIVE"],
    ..SqlLintContribution::EMPTY
};
