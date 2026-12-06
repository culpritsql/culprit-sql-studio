//! T-SQL statement marking, hint/statistics inspection, defaults, procedure headers, and relational inputs.

pub use culprit_mssql::catalog::defaults::{DefaultGenerator, mssql_default_generator};
pub use culprit_mssql_portable::plan::sql::{
    MssqlRelationName, MssqlRelationReference, mssql_declared_table_variable, mssql_procedure_table_parameters,
    mssql_redacted_relational_references, mssql_relational_references,
};

/// Whether T-SQL explicitly asks to compile a statement on every run with `OPTION (RECOMPILE)`, including a list
/// with other query hints. Literals, comments and quoted names cannot supply the hint; unreadable text is unknown.
pub fn has_mssql_recompile_hint(text: &str) -> bool {
    crate::engines::native_policy::mssql().compilation_recheck_directive().is_some_and(|directive| {
        crate::sql::has_compilation_directive(text, crate::engines::native_filter_grammar(), directive)
    })
}

pub use crate::engines::mssql_statistics_target;

pub use culprit_mssql_portable::mark_mssql_statements;
