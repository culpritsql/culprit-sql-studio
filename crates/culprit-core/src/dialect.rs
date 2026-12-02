//! SQL grammar and catalog DDL for scripts Culprit presents to an operator.

pub(crate) mod grammar;
mod identifiers;
mod snapshot_ddl;
#[cfg(test)]
mod tests;

#[cfg(feature = "telemetry")]
pub(crate) use grammar::strip_asc_desc;
pub use grammar::{Dialect, IndexKeys, NewIndex, Online, quote_strict};
pub(crate) use grammar::{included, unique};
pub use identifiers::CatalogIdentifier;
pub(crate) use identifiers::identifier_token_end;
pub use snapshot_ddl::{TableDdl, TableDdlItem};
#[cfg(feature = "telemetry")]
pub use snapshot_ddl::{snapshot_table_ddls, table_ddl};
