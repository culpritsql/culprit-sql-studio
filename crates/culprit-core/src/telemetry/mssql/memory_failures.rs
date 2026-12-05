//! Native memory-failure facts and capture limits supplied by SQL Server Knowledge.
pub use crate::operations::MemoryFailureSnapshot;
pub use culprit_mssql::memory_failures::{
    MAX_MEMORY_FAILURE_JSON_UTF16, MAX_MEMORY_FAILURE_OBSERVATIONS, MemoryFailureJsonDocument,
    MemoryFailureJsonQualification, MssqlOutOfMemoryObservation,
};

#[cfg(test)]
mod tests;
