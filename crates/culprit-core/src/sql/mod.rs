//! Statement-level SQL lexing for every engine: enough to tell one statement from several and reads from writes, without
//! a parser. Text from a workload or an agent is untrusted, so the rules are conservative: anything this can't lex with
//! confidence is treated as unsafe. It is a guard in front of the engines' own protections (read-only sessions and
//! transactions, prepared statements), never a replacement for them.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod inspect;
mod lexer;
pub(crate) mod maintenance;
mod mssql;
mod predicate;
mod preview;
mod safety;
pub(crate) mod scanner;
#[cfg(test)]
mod scoped_parity;
#[cfg(test)]
mod tests;

pub use culprit_model::error_detail::StatementProblem;
pub use inspect::resolve_write_targets_for_grammar;
pub use inspect::{creates_index_for_grammar, creates_unfiltered_index_for_grammar};
pub use inspect::{
    cte_write_target_for_grammar, extract_call_site, has_compilation_directive, has_limit_for_grammar,
    isolated_counter_update_for_grammar, limit_count_for_grammar, offset_count_for_grammar, table_aliases_for_grammar,
    tables_in_for_grammar,
};
pub use lexer::{
    LexError, balanced_parens, block_comment_end, block_comments_for_grammar, block_comments_in_prefix_for_grammar,
    clean_identifier, dollar_quote_end, dollar_quoted_end, dollar_tag, escape_string_end, identifier_parts, line_end,
    opaque_identifier_spans, quoted_end, skip_quoted_bytes, split_top_level_and, unquote_identifier,
};
pub(crate) use lexer::{readings_for_grammar, strip_outer_parens};
pub use maintenance::maintenance_statement_for_grammar;
pub use mssql::{
    DefaultGenerator, MssqlRelationName, MssqlRelationReference, has_mssql_recompile_hint, mark_mssql_statements,
    mssql_declared_table_variable, mssql_default_generator, mssql_procedure_table_parameters,
    mssql_redacted_relational_references, mssql_relational_references, mssql_statistics_target,
};
pub use predicate::same_predicate;
pub use preview::{ColumnSort, SortDirection, TablePreview, TablePreviewOptions, table_preview_sql_for_grammar};
pub use safety::reads_only_for_grammar;
pub use safety::{
    check_for_grammar, is_session_statement, read_only_statement_for_grammar, single_statement_for_grammar,
    statement_spans, without_parameter_list,
};

/// What a statement does, for the question asked before it changes data on production.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct StatementCheck {
    /// One statement that only reads: it runs without asking, inside a read-only transaction where the engine has one.
    pub reads_only: bool,
    /// The leading keyword, e.g. `UPDATE`.
    pub verb: String,
    /// Why this one deserves a second look (it touches every row, or removes an object), when it does.
    pub warning: Option<String>,
    /// Why the text can't run as one statement (several statements, an unclosed quote), when it can't.
    pub problem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub problem_kind: Option<StatementProblem>,
}
