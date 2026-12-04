//! SQL grammar and catalog DDL for scripts Culprit presents to an operator.

pub(crate) use culprit_model::dialect::grammar;
mod identifiers;

mod snapshot_ddl;
#[cfg(test)]
mod tests;

pub(crate) use culprit_model::MaintenanceKind;
pub(crate) use grammar::ReadSafetyProfile;
pub(crate) use grammar::strip_asc_desc;
pub use grammar::{
    Backslash, CompilationDirective, DashCommentRule, Dialect, DollarQuote, DoubleQuote, GrammarProfile,
    HashLineComment, IdentifierQuote, ImplicitStatementBoundary, IndexKeys, LineCommentEnd, LineCommentKind, NewIndex,
    Online, PredicateCase, PreviewLimit, SettingTextLiteral, SqlMode, SqlToken, UnicodeQuotes,
};
pub use grammar::{CreateIndexGrammar, MaintenanceGrammar};
pub use identifiers::CatalogIdentifier;
pub use identifiers::{catalog_identifier_parts_for_grammar, statement_identifier_prefix_for_grammar};
pub use snapshot_ddl::snapshot_table_ddls_for;
pub use snapshot_ddl::{TableDdl, TableDdlItem};
