//! Native request, statement and source limits for targeted page observations.
use super::MAX_PAGE_WAIT_OBSERVATIONS;
use culprit_protocol::CollectionBudget;
const MAX_QUERIES: u32 = 18; // Local identity guards, observed pages/SQL and at most two targeted-index reads.

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_PAGE_WAIT_OBSERVATIONS as u32 + 1),
        page_rows: requested.page_rows.min(MAX_PAGE_WAIT_OBSERVATIONS as u32),
        max_sql_bytes: requested.max_sql_bytes.min(16 * 1024),
        max_queries: requested.max_queries.min(MAX_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}

pub fn focused_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = bounded_budget(requested);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(1);
    budget.page_rows = budget.page_rows.min(1);
    budget
}

/// A selected page plus its finite roster, guarded payload and final source checks.
pub fn writer_budget(requested: &CollectionBudget) -> CollectionBudget {
    const MAX_WRITER_QUERIES: u32 = 28;
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_WRITER_QUERIES),
        max_plan_bytes: requested.max_plan_bytes.min(64 * 1024),
        ..focused_budget(requested)
    }
}
