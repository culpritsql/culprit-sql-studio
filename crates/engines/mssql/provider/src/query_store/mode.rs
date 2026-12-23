//! Provider and pure settings consumers use the same native state semantics.
pub(crate) use culprit_mssql_knowledge::query_store::QueryStoreReadMode as ReadMode;

#[cfg(test)]
mod tests;
