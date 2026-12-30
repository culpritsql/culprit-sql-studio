//! Shared-memory allocation snapshots require a stable source across both bounds.
use super::*;
#[cfg(any(test, feature = "native-test-support"))]
pub use crate::memory::MAX_ALLOCATIONS;
pub use crate::memory::{Access, SOURCE_NAME, permission_error, rights, supported};
use culprit_model::native_counters::NativeCounterSet;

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
) -> Result<Vec<NativeCounterSet>> {
    let (started_at, limit, sql) = crate::memory::prepare_read(version, started_at, limit)?;
    let rows = reader.query(&sql, limit + 1).await?;
    crate::memory::decode_rows(&rows, &started_at, limit)
}

/// The memory allocation declaration counts session setup and both metadata observations.
pub fn scan_budget() -> culprit_protocol::CollectionBudget {
    const SETUP_AND_READS: u32 = 5;
    culprit_protocol::CollectionBudget {
        max_queries: SETUP_AND_READS,
        max_snapshot_rows: crate::memory::MAX_ALLOCATIONS as u32,
        ..Default::default()
    }
}

pub async fn read_snapshot<R: QueryRead>(reader: &mut R, host: &str, port: u16) -> Result<Vec<NativeCounterSet>> {
    let before = metadata::read(reader, host, port).await?;
    match access(reader, before.version).await? {
        Access::Available => {}
        Access::Restricted => return Err(permission_error(before.version)),
        Access::Unsupported => return Err(CollectionStop::SourceChanged.error()),
    }
    let values = read(reader, before.version, &before.started_at, crate::memory::MAX_ALLOCATIONS).await?;
    let after = metadata::read(reader, host, port).await?;
    if !before.same_source(&after) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(values)
}

pub type Observation = (Option<Vec<NativeCounterSet>>, culprit_model::Coverage);

pub fn complete(result: Result<Vec<NativeCounterSet>>, shutdown: culprit_protocol::SourceShutdown) -> Observation {
    let result = if shutdown == culprit_protocol::SourceShutdown::Unconfirmed {
        Err(CollectionStop::CancellationUnconfirmed.error())
    } else {
        result
    };
    let mut coverage = culprit_model::Coverage::default();
    let counters = coverage.read_rows(&crate::scan_sources::SHARED_MEMORY_ALLOCATIONS, result);
    (counters, coverage)
}
