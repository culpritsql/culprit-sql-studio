//! Bounds and native progress observation for a selected PostgreSQL backend.
use culprit_protocol::{CollectionBudget, request_work::MAX_CURRENT_REQUEST_WORK_SQL_BYTES};
pub(crate) mod analyze;
pub(crate) mod cluster;
pub(crate) mod copy;
pub(crate) mod index;
pub(crate) use index::read_wait;
pub(crate) mod maintenance;
pub mod reader;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod vacuum;

#[cfg(feature = "native-test-support")]
pub use {copy::read as read_copy, maintenance::read as read_maintenance};

// One owned setup, two database/member bounds, two actor points and at most four selected progress views.
const MAX_PROGRESS_QUERIES: u32 = 11;
const MAX_LIVE_PROGRESS_QUERIES: u32 = MAX_PROGRESS_QUERIES + 1;
// One setup, two native metadata/member bounds, two actor points and one selected COPY read.
const MAX_CURRENT_WORK_QUERIES: u32 = 8;
const MAX_PROGRESS_ROWS: u32 = 1;
const PROGRESS_STATEMENT_TIMEOUT_MS: u32 = 1_000;
const PROGRESS_TOTAL_TIMEOUT_MS: u32 = 5_000;

/// State, waits, elapsed time and command progress. The caller adds the estimated plan when asked for it.
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_queries = budget.max_queries.min(MAX_PROGRESS_QUERIES);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_PROGRESS_ROWS);
    budget.page_rows = budget.page_rows.min(MAX_PROGRESS_ROWS);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(PROGRESS_STATEMENT_TIMEOUT_MS);
    budget.total_timeout_ms = budget.total_timeout_ms.min(PROGRESS_TOTAL_TIMEOUT_MS);
    budget
}

pub fn current_work_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = bounded_budget(requested);
    budget.max_queries = budget.max_queries.min(MAX_CURRENT_WORK_QUERIES);
    budget.max_sql_bytes = budget.max_sql_bytes.min(MAX_CURRENT_REQUEST_WORK_SQL_BYTES as u32);
    budget
}

pub fn live_progress_budget() -> CollectionBudget {
    let mut budget = bounded_budget(&CollectionBudget::default());
    budget.max_queries = MAX_LIVE_PROGRESS_QUERIES;
    budget
}
