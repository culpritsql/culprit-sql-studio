use culprit_protocol::CollectionBudget;
use culprit_protocol::MAX_BLOCKING_PARTICIPANTS;
// Seven owned setup phases, both metadata5 bounds, consumers+MDL2, exact root2,
// paired data/metadata edges8 and paired selected participants4. PREPARE is always charged.
const MAX_QUERIES: u32 = 33;
// Explicit deep ticket endpoints each pay PREPARE + execute. The builtin path remains 33.
pub const METADATA_MAX_QUERIES: u32 = 37;
const MAX_BYTES: u32 = 1024 * 1024;
const MAX_SQL_BYTES: u32 = 64 * 1024;
const STATEMENT_TIMEOUT_MS: u32 = 1000;
const TOTAL_TIMEOUT_MS: u32 = 5000;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded(requested, MAX_QUERIES)
}
pub fn metadata_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded(requested, METADATA_MAX_QUERIES)
}
fn bounded(requested: &CollectionBudget, queries: u32) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_queries = budget.max_queries.min(queries);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_BLOCKING_PARTICIPANTS);
    budget.page_rows = budget.page_rows.min(MAX_BLOCKING_PARTICIPANTS);
    budget.total_bytes = budget.total_bytes.min(MAX_BYTES);
    budget.page_bytes = budget.page_bytes.min(budget.total_bytes);
    budget.max_sql_bytes = budget.max_sql_bytes.min(MAX_SQL_BYTES);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(STATEMENT_TIMEOUT_MS);
    budget.total_timeout_ms = budget.total_timeout_ms.min(TOTAL_TIMEOUT_MS);
    budget
}
pub fn ticket_limit(budget: &CollectionBudget) -> u32 {
    budget.max_snapshot_rows.min(MAX_BLOCKING_PARTICIPANTS).saturating_sub(2)
}
