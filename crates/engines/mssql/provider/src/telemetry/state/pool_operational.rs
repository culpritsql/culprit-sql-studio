//! Cap native work including connection setup.
use super::*;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_model::{SharedResourceIdentity, SharedResourceKind};
pub(super) use culprit_mssql_knowledge::operations::reads::current::pool::is_pool;
// Azure profile1 + three native anchor/process/roster observations3x3 + five pressure admissions5
// + clerks1/scheduler-layout+rows2/counters1/files1/tempdb1 + the existing owned SET1 = 22.
const MAX_TOTAL_QUERIES: u32 = 22;
const MAX_CURRENT_ROWS: u32 = 10_000;
const MAX_PAGE_BYTES: u32 = 512 * 1024;
const MAX_TOTAL_BYTES: u32 = 8 * 1024 * 1024;
const STATEMENT_TIMEOUT_MS: u32 = 1000;
const TOTAL_TIMEOUT_MS: u32 = 15_000;
pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: caller.max_queries.min(MAX_TOTAL_QUERIES),
        max_snapshot_rows: caller.max_snapshot_rows.min(MAX_CURRENT_ROWS),
        page_rows: caller.page_rows.min(MAX_CURRENT_ROWS),
        page_bytes: caller.page_bytes.min(MAX_PAGE_BYTES),
        total_bytes: caller.total_bytes.min(MAX_TOTAL_BYTES),
        statement_timeout_ms: caller.statement_timeout_ms.min(STATEMENT_TIMEOUT_MS),
        total_timeout_ms: caller.total_timeout_ms.min(TOTAL_TIMEOUT_MS),
        ..caller.clone()
    }
}
#[cfg(any(test, feature = "native-test-support"))]
mod archive_fixture;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use archive_fixture::pool_operational_fixture;
#[cfg(test)]
mod tests;
