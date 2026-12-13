//! Native DDL lint facts for the admitted engine.
use culprit_check_kit::sql_lint::SqlLintContribution;

pub static CONTRIBUTION: SqlLintContribution =
    SqlLintContribution { volatile_default_functions: &["RAND", "UUID"], ..SqlLintContribution::EMPTY };
