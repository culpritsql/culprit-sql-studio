//! SQL grammar and catalog DDL for scripts Culprit presents to an operator.

pub(crate) use culprit_model::dialect::grammar;
mod identifiers;

mod snapshot_ddl;
#[cfg(test)]
mod tests;

pub(crate) use grammar::strip_asc_desc;
pub use snapshot_ddl::snapshot_table_ddls_for;
