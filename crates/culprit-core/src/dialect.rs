//! SQL grammar and catalog DDL for scripts Culprit presents to an operator.

pub(crate) mod grammar;
mod identifiers;
#[cfg(feature = "telemetry")]
pub(crate) mod maintenance_kind;
mod snapshot_ddl;
#[cfg(test)]
mod tests;

pub(crate) use grammar::ReadSafetyProfile;
#[cfg(feature = "telemetry")]
pub(crate) use grammar::strip_asc_desc;
pub use grammar::{
    Backslash, CompilationDirective, DashCommentRule, Dialect, DollarQuote, DoubleQuote, GrammarProfile,
    HashLineComment, IdentifierQuote, ImplicitStatementBoundary, IndexKeys, LineCommentEnd, LineCommentKind, NewIndex,
    Online, PredicateCase, PreviewLimit, SettingTextLiteral, SqlMode, SqlToken, UnicodeQuotes, quote_strict,
};
#[cfg(feature = "telemetry")]
pub use grammar::{CreateIndexGrammar, MaintenanceGrammar};
pub(crate) use grammar::{included, unique};
pub use identifiers::CatalogIdentifier;
pub(crate) use identifiers::identifier_token_end_for_grammar;
pub use identifiers::{catalog_identifier_parts_for_grammar, statement_identifier_prefix_for_grammar};
#[cfg(feature = "telemetry")]
pub(crate) use maintenance_kind::MaintenanceKind;
pub use snapshot_ddl::{TableDdl, TableDdlItem};
#[cfg(feature = "telemetry")]
pub use snapshot_ddl::{snapshot_table_ddls, snapshot_table_ddls_for, table_ddl};
