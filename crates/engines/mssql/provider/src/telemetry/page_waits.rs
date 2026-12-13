//! Explicit current page targets: native acquisition is identical to scans, while FrozenSource owns delivery.
use culprit_protocol::CollectionBudget;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::PAGE_WAITS, requested)
}
pub fn holder_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::PAGE_HOLDERS, requested)
}
pub fn writer_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::PAGE_WRITERS, requested)
}
pub fn focused_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::FOCUSED_PAGE_WAITS, requested)
}

#[cfg(test)]
mod tests;
