//! Explicit current page targets: native acquisition is identical to scans, while FrozenSource owns delivery.
use crate::read::ReadSession;
use culprit_protocol::CollectionBudget;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(
        requested,
        culprit_mssql_knowledge::request_work::page_waits::budget::bounded_budget(requested),
    )
}
pub fn holder_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(requested, crate::activity::page_targets::holders::bounded_budget(requested))
}
/// The ordinary eighteen-query page profile plus a finite roster, guarded payload and final page/source checks.
/// This is a safety envelope, not a cost qualification or a change to default collection.
pub fn writer_budget(requested: &CollectionBudget) -> CollectionBudget {
    const MAX_WRITER_QUERIES: u32 = 28;
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_WRITER_QUERIES + ReadSession::SESSION_SETUP_QUERIES),
        max_plan_bytes: requested.max_plan_bytes.min(64 * 1024),
        ..focused_budget(requested)
    }
}
pub fn focused_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = bounded_budget(requested);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(1);
    budget.page_rows = budget.page_rows.min(1);
    budget
}

#[cfg(test)]
mod tests;
