//! Shared grammar facts and small operations on delimited names and tokens.

pub mod grammar;
mod identifiers;
pub mod lexical;
pub mod maintenance;
mod maintenance_kind;
mod own_syntax;

pub use grammar::*;
pub use identifiers::{
    CatalogIdentifier, catalog_identifier_parts_for_grammar, identifier_token_end_for_grammar,
    statement_identifier_prefix_for_grammar,
};
pub use lexical::{clean_identifier, identifier_parts, quoted_end, skip_quoted_bytes, unquote_identifier};
pub use maintenance_kind::{MAX_MAINTENANCE_STATEMENT_BYTES, MaintenanceKind, StatementMaintenance};
pub use own_syntax::{OwnSyntax, ReadSyntax, SyntaxPart, SyntaxToken};

#[cfg(all(not(culprit_browser_catalog), feature = "native-profile"))]
mod snapshot_ddl;
#[cfg(all(not(culprit_browser_catalog), feature = "native-profile"))]
pub use snapshot_ddl::TableDefinition;
