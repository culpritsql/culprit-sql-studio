use culprit_protocol::CollectionBudget;

const MAX_DEADLOCK_ROWS: u32 = 16;
// Seven owned setup phases, five metadata phases at each bound (observe before/after + verify),
// plus SHOW ENGINE INNODB STATUS and @@system_time_zone.
const MAX_DEADLOCK_QUERIES: u32 = 25;
const MAX_PAGE_BYTES: u32 = 512 * 1024;
const MAX_TOTAL_BYTES: u32 = 4 * 1024 * 1024;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_DEADLOCK_ROWS);
    budget.page_rows = budget.page_rows.min(MAX_DEADLOCK_ROWS).min(budget.max_snapshot_rows);
    budget.max_pages = budget.max_pages.min(MAX_DEADLOCK_ROWS);
    budget.page_bytes = budget.page_bytes.min(MAX_PAGE_BYTES);
    budget.total_bytes = budget.total_bytes.min(MAX_TOTAL_BYTES);
    budget.page_bytes = budget.page_bytes.min(budget.total_bytes);
    budget.max_sql_bytes = budget.max_sql_bytes.min(budget.total_bytes);
    budget.max_plan_bytes = budget.max_plan_bytes.min(budget.total_bytes);
    budget.max_queries = budget.max_queries.min(MAX_DEADLOCK_QUERIES);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(1_000);
    budget.total_timeout_ms = budget.total_timeout_ms.min(5_000);
    budget
}
