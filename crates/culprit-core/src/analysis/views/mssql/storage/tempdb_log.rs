//! Shared tempdb log points stay independent of data-file allocations, application SQL and transaction owners.
pub(super) use culprit_mssql::resources::space::allocations::{
    tempdb_log_explanation as explanation, tempdb_log_free_bytes as free_bytes,
};

#[cfg(test)]
mod tests;
