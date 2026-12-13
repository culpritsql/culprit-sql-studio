//! Driver execution for PostgreSQL shared-memory allocations; SQL and decoding live in Knowledge.
use super::*;
#[cfg(any(test, feature = "native-test-support"))]
pub use crate::memory::MAX_ALLOCATIONS;
pub use crate::memory::{Access, SOURCE_NAME, permission_error, supported};

pub async fn access<R: QueryRead>(reader: &mut R, version: u32) -> Result<Access> {
    if !supported(version) {
        return Ok(Access::Unsupported);
    }
    let row = one(reader, &crate::memory::access_sql()).await?;
    crate::memory::decode_access(&row)
}

/// Reuse the caller's owned native session and shutdown policy. No new connection or instrumentation is created.
pub async fn read<R: QueryRead>(
    reader: &mut R,
    version: u32,
    started_at: &str,
    limit: usize,
) -> Result<Vec<culprit_model::native_counters::NativeCounterSet>> {
    let (started_at, limit, sql) = crate::memory::prepare_read(version, started_at, limit)?;
    let rows = reader.query(&sql, limit + 1).await?;
    crate::memory::decode_rows(&rows, &started_at, limit)
}
