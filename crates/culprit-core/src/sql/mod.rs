//! Statement-level SQL lexing and inspection bridges over `culprit_model::sql` and engine-portable helpers.

#[cfg(test)]
mod inspect_tests;
#[cfg(test)]
#[path = "maintenance/tests.rs"]
mod maintenance_tests;
#[cfg(test)]
mod predicate_tests;
#[cfg(test)]
mod preview_tests;
#[cfg(test)]
mod safety_tests;
#[cfg(test)]
mod scoped_parity;
#[cfg(test)]
mod tests;

// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_model::error_detail::StatementProblem;
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_model::sql::lexer::{
    LexError, block_comments_for_grammar, block_comments_in_prefix_for_grammar, clean_identifier, dollar_quote_end,
    dollar_quoted_end, dollar_tag, escape_string_end, identifier_parts, line_end, opaque_identifier_spans, quoted_end,
    skip_quoted_bytes, unquote_identifier,
};
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_model::sql::{
    ColumnSort, SortDirection, StatementCheck, TablePreview, TablePreviewOptions, balanced_parens, block_comment_end,
    check_for_grammar, creates_index_for_grammar, creates_unfiltered_index_for_grammar, cte_write_target_for_grammar,
    extract_call_site, has_compilation_directive, has_limit_for_grammar, is_session_statement,
    isolated_counter_update_for_grammar, limit_count_for_grammar, maintenance_statement_for_grammar,
    offset_count_for_grammar, read_only_statement_for_grammar, reads_only_for_grammar,
    resolve_write_targets_for_grammar, same_predicate, single_statement_for_grammar, split_top_level_and,
    statement_spans, table_aliases_for_grammar, table_preview_sql_for_grammar, tables_in_for_grammar,
    without_parameter_list,
};
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_mssql::catalog::defaults::{DefaultGenerator, mssql_default_generator};
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_mssql_portable::plan::sql::{
    MssqlRelationName, MssqlRelationReference, mssql_declared_table_variable, mssql_procedure_table_parameters,
    mssql_redacted_relational_references, mssql_relational_references,
};
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_mssql_portable::{has_mssql_recompile_hint, mark_mssql_statements, mssql_statistics_target};
