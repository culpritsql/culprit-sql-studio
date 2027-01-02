//! Native request, statement and source limits for targeted page observations.
use super::MAX_PAGE_WAIT_OBSERVATIONS;
use culprit_protocol::CollectionBudget;
// Local identity guards, observed pages/SQL, the names of tables in other databases and at most two targeted-index reads.
const MAX_QUERIES: u32 = 19;

const WRITER_ENVELOPE_BYTES: usize = 4096;

/// The native reader and the final bound observation use the same wire ceiling.
pub fn record_limit(budget: &CollectionBudget) -> usize {
    budget.page_bytes.min(budget.total_bytes) as usize
}

pub fn writer_record_limit(budget: &CollectionBudget) -> usize {
    record_limit(budget).saturating_sub(WRITER_ENVELOPE_BYTES)
}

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

/// One question about a page also asks what everybody ran who waited for it. That is one query, and a second one if
/// somebody begins to change a procedure in between.
pub fn focused_budget(requested: &CollectionBudget) -> CollectionBudget {
    const MAX_TEXT_QUERIES: u32 = 2;
    let mut budget = bounded_budget(requested);
    budget.max_queries = requested.max_queries.min(MAX_QUERIES + MAX_TEXT_QUERIES);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_record_budget_reserves_the_envelope_inside_both_ceilings() {
        let bytes = WRITER_ENVELOPE_BYTES as u32;
        for (page_bytes, total_bytes) in [(bytes + 5, bytes + 9), (bytes + 9, bytes + 5)] {
            let budget = CollectionBudget { page_bytes, total_bytes, ..CollectionBudget::default() };
            assert_eq!(record_limit(&budget), bytes as usize + 5);
            assert_eq!(writer_record_limit(&budget), 5);
        }
        let tiny = CollectionBudget { total_bytes: bytes - 1, ..CollectionBudget::default() };
        assert_eq!(writer_record_limit(&tiny), 0);
    }
}
