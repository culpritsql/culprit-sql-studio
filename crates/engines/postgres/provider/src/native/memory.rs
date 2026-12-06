//! Driver execution for PostgreSQL shared-memory allocations; SQL and decoding live in Knowledge.
use super::*;
#[cfg(any(test, feature = "native-test-support"))]
pub use culprit_postgres_knowledge::memory::MAX_ALLOCATIONS;
pub use culprit_postgres_knowledge::memory::{Access, SOURCE_NAME, permission_error, supported};
#[cfg(test)]
pub(crate) use culprit_postgres_knowledge::memory::{FIELDS, decode_values};

pub async fn access<R: QueryRead>(reader: &mut R, version: u32) -> Result<Access> {
    if !supported(version) {
        return Ok(Access::Unsupported);
    }
    let row = one(reader, &culprit_postgres_knowledge::memory::access_sql()).await?;
    culprit_postgres_knowledge::memory::decode_access(&row)
}

/// Reuse the caller's owned native session and shutdown policy. No new connection or instrumentation is created.
pub async fn read<R: QueryRead>(
    reader: &mut R,
    version: u32,
    started_at: &str,
    limit: usize,
) -> Result<Vec<culprit_model::native_counters::NativeCounterSet>> {
    let (started_at, limit, sql) = culprit_postgres_knowledge::memory::prepare_read(version, started_at, limit)?;
    let rows = reader.query(&sql, limit + 1).await?;
    culprit_postgres_knowledge::memory::decode_rows(&rows, &started_at, limit)
}

#[cfg(test)]
mod tests;
