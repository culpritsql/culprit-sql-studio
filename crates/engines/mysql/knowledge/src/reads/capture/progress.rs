use culprit_protocol::CollectionBudget;
use culprit_protocol::request_work::MAX_CURRENT_REQUEST_WORK_SQL_BYTES;
pub const MAX_SOURCE_QUERIES: u32 = 24;
pub const MAX_LIVE_QUERIES: u32 = 25;
const MAX_STATEMENT_MS: u32 = 1_000;
const MAX_TOTAL_MS: u32 = 5_000;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded(requested, MAX_SOURCE_QUERIES)
}
pub fn bounded(requested: &CollectionBudget, queries: u32) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_queries = budget.max_queries.min(queries);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(1);
    budget.page_rows = budget.page_rows.min(1);
    budget.max_sql_bytes = budget.max_sql_bytes.min(MAX_CURRENT_REQUEST_WORK_SQL_BYTES as u32);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(MAX_STATEMENT_MS);
    budget.total_timeout_ms = budget.total_timeout_ms.min(MAX_TOTAL_MS);
    budget
}
