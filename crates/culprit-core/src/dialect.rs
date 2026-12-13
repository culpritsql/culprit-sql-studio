//! SQL grammar and catalog DDL for scripts Culprit presents to an operator.

mod identifiers;

mod snapshot_ddl;
#[cfg(test)]
mod tests;

pub use snapshot_ddl::snapshot_table_ddls_for;
